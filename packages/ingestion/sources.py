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
    return connectors
