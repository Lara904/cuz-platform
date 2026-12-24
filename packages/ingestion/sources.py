# packages/ingestion/sources.py
"""Fabrique des connecteurs par source (utilisée par run_scan et les CronJobs de réconciliation)."""

import logging
import os
from typing import Any

logger = logging.getLogger(__name__)

TENANT = "acmecorp"


def build_connectors(tenant_id: str = TENANT) -> dict[str, Any]:
    """Instancie les connecteurs disponibles ; un connecteur mal configuré est ignoré."""
    connectors: dict[str, Any] = {}
    try:
        from packages.connectors.minio_connector.connector import MinIOConnector

        connectors["minio"] = MinIOConnector(
            tenant_id=tenant_id,
            endpoint=os.getenv("MINIO_ENDPOINT", "localhost:9000"),
            access_key=os.getenv("MINIO_USER", ""),
            secret_key=os.getenv("MINIO_PASSWORD", ""),
            secure=False,
            # DEC-049 : accès IAM (comptes, policies -> buckets), droits admin requis
            scan_iam=os.getenv("MINIO_SCAN_IAM", "true").lower() != "false",
        )
    except Exception as e:
        logger.warning("MinIO ignoré : %s", e)
    try:
        from packages.connectors.gitea.connector import GiteaConnector

        connectors["gitea"] = GiteaConnector(
            tenant_id=tenant_id,
            base_url=os.getenv("GITEA_URL", "http://localhost:3000"),
            admin_token=os.getenv("GITEA_ADMIN_TOKEN", ""),
            org="acmecorp",
        )
    except Exception as e:
        logger.warning("Gitea ignoré : %s", e)
    try:
        from packages.connectors.entra_id.connector import EntraIDConnector

        connectors["entra_id"] = EntraIDConnector(
            tenant_id_cuz=tenant_id,
            entra_tenant_id=os.getenv("ENTRA_TENANT_ID", ""),
            client_id=os.getenv("ENTRA_CLIENT_ID", ""),
            client_secret=os.getenv("ENTRA_CLIENT_SECRET", ""),
            # DEC-052 : rôles d'administration (Directory.Read.All)
            scan_roles=os.getenv("ENTRA_SCAN_ROLES", "true").lower() != "false",
        )
    except Exception as e:
        logger.warning("Entra ID ignoré : %s", e)
    try:
        from packages.connectors.servicenow.connector import ServiceNowConnector

        connectors["servicenow"] = ServiceNowConnector(
            tenant_id=tenant_id,
            instance_url=os.getenv("SERVICENOW_URL", ""),
            client_id=os.getenv("SERVICENOW_CLIENT_ID", ""),
            client_secret=os.getenv("SERVICENOW_CLIENT_SECRET", ""),
            username=os.getenv("SERVICENOW_USER", ""),
            password=os.getenv("SERVICENOW_PASSWORD", ""),
        )
    except Exception as e:
        logger.warning("ServiceNow ignoré : %s", e)
    try:
        from packages.connectors.terraform.connector import TerraformConnector

        connectors["terraform"] = TerraformConnector(tenant_id=tenant_id, config={})
    except Exception as e:
        logger.warning("Terraform ignoré : %s", e)
    sim_url = os.getenv("CLOUD_DETECTION_SIM_URL")
    if sim_url:
        from packages.connectors.cloud_detection.connector import CloudDetectionConnector

        connectors["cloud_detection"] = CloudDetectionConnector(tenant_id, sim_url, {})
    vuln_url = os.getenv("VULN_SCANNER_URL")
    vuln_fixtures = os.getenv("VULN_SCANNER_FIXTURES", "tests/fixtures/acmecorp_cves.json")
    if vuln_url or os.path.exists(vuln_fixtures):
        from packages.connectors.vuln_scanner.connector import VulnScannerConnector

        connectors["vuln_scanner"] = VulnScannerConnector(
            tenant_id,
            scanner_url=vuln_url or "",
            api_key=os.getenv("VULN_SCANNER_API_KEY", ""),
            fixtures_path=None if vuln_url else vuln_fixtures,
        )
    crypto_fixtures = os.getenv(
        "CRYPTO_SCAN_FIXTURES", "tests/fixtures/acmecorp_crypto_endpoints.json"
    )
    if os.path.exists(crypto_fixtures):
        from packages.connectors.crypto_scan.connector import CryptoScanConnector

        connectors["crypto_scan"] = CryptoScanConnector(tenant_id, fixtures_path=crypto_fixtures)
    kubeconfig = os.getenv("KUBECONFIG_PATH")
    if kubeconfig:
        try:
            from packages.connectors.kubernetes.connector import KubernetesConnector

            connectors["kubernetes"] = KubernetesConnector(
                tenant_id,
                kubeconfig_path=kubeconfig,
                # DEC-052 : RBAC (rôles, bindings), ClusterRole cuz-reader étendu
                scan_rbac=os.getenv("K8S_SCAN_RBAC", "true").lower() != "false",
            )
        except Exception as e:
            logger.warning("Kubernetes ignoré : %s", e)
    connectors.update(build_exhaustivity_connectors(tenant_id))
    return connectors


def _fixture(env: str, default: str) -> str | None:
    """Chemin de l'env, sinon la fixture AcmeCorp si elle existe. `none` désactive."""
    value = os.getenv(env, default)
    if value.lower() == "none":
        return None
    return value if os.path.exists(value) else None


def build_exhaustivity_connectors(tenant_id: str = TENANT) -> dict[str, Any]:
    """DEC-053 : connecteurs P2.19 à P2.24. Les sources sur fichier (logs sortants, notes de
    frais, export réseau, export EA) prennent par défaut les fixtures AcmeCorp ; les sources
    vivantes (cloud, Prometheus, Vault) ne sont actives que si leur variable est posée."""
    connectors: dict[str, Any] = {}
    egress = _fixture("NETWORK_EGRESS_LOGS", "tests/fixtures/acmecorp_network_egress.csv")
    if egress:
        from packages.connectors.network_egress.connector import NetworkEgressConnector

        connectors["network_egress"] = NetworkEgressConnector(tenant_id, egress)
    expenses = _fixture("EXPENSE_EXPORT", "tests/fixtures/acmecorp_expenses.csv")
    if expenses:
        from packages.connectors.expense.connector import ExpenseConnector

        connectors["expense"] = ExpenseConnector(tenant_id, expenses)
    provider = os.getenv("CLOUD_GENERIC_PROVIDER", "").lower()
    if provider:
        try:
            from packages.connectors.cloud_generic.azure import AzureResourceGraphClient
            from packages.connectors.cloud_generic.connector import CloudGenericConnector

            fixtures = os.getenv("CLOUD_GENERIC_FIXTURES") or None
            client = None
            if provider == "azure" and not fixtures:
                subs = [s for s in os.getenv("AZURE_SUBSCRIPTION_IDS", "").split(",") if s]
                client = AzureResourceGraphClient(
                    os.getenv("ENTRA_TENANT_ID", ""),
                    os.getenv("ENTRA_CLIENT_ID", ""),
                    os.getenv("ENTRA_CLIENT_SECRET", ""),
                    subscriptions=subs,
                )
            connectors["cloud_generic"] = CloudGenericConnector(
                tenant_id, provider, fixtures_path=fixtures, azure_client=client
            )
        except Exception as e:
            logger.warning("Cloud générique ignoré : %s", e)
    prometheus = os.getenv("PROMETHEUS_URL")
    if prometheus:
        from packages.connectors.observability.connector import ObservabilityConnector

        connectors["observability"] = ObservabilityConnector(
            tenant_id, prometheus, bearer_token=os.getenv("PROMETHEUS_TOKEN", "")
        )
    mode = os.getenv("NETWORK_PHYSICAL_MODE", "export").lower()
    try:
        from packages.connectors.network_physical.connector import NetworkPhysicalConnector

        if mode == "snmp":
            from packages.connectors.network_physical.snmp import CliSnmpWalker

            hosts = [h for h in os.getenv("NETWORK_SNMP_HOSTS", "").split(",") if h]
            connectors["network_physical"] = NetworkPhysicalConnector(
                tenant_id,
                "snmp",
                snmp_hosts=hosts,
                walker=CliSnmpWalker(os.getenv("NETWORK_SNMP_COMMUNITY", "public")),
            )
        elif mode == "export":
            inventory = _fixture(
                "NETWORK_INVENTORY_EXPORT", "tests/fixtures/acmecorp_network_inventory.csv"
            )
            links = _fixture("NETWORK_LINKS_EXPORT", "tests/fixtures/acmecorp_network_links.csv")
            if inventory and links:
                connectors["network_physical"] = NetworkPhysicalConnector(
                    tenant_id, "export", inventory_path=inventory, links_path=links
                )
    except Exception as e:
        logger.warning("Réseau physique ignoré : %s", e)
    ea_export = _fixture("EA_EXPORT", "tests/fixtures/acmecorp_ea_export.json")
    if ea_export:
        from packages.connectors.ea_tool.connector import EAToolConnector

        connectors["ea_tool"] = EAToolConnector(tenant_id, ea_export)
    vault_addr, vault_token = os.getenv("ACME_VAULT_ADDR"), os.getenv("ACME_VAULT_SCAN_TOKEN")
    if vault_addr and vault_token:
        from packages.connectors.secrets_manager.connector import (
            DEFAULT_STALE_DAYS,
            SecretsManagerConnector,
        )
        from packages.connectors.secrets_manager.vault import VaultMetadataClient

        connectors["secrets_manager"] = SecretsManagerConnector(
            tenant_id,
            VaultMetadataClient(
                vault_addr, vault_token, mount=os.getenv("ACME_VAULT_KV_MOUNT", "secret")
            ),
            stale_days=float(os.getenv("SECRET_STALE_DAYS", str(DEFAULT_STALE_DAYS))),
        )
    return connectors
