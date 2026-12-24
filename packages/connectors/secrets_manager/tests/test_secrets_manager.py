# P2.24 (DEC-053) : gestionnaire de secrets (Vault KV v2), métadonnées seulement.
from datetime import UTC, datetime

import httpx
import pytest

from packages.connectors.secrets_manager.connector import (
    SecretsManagerConnector,
    group_by_application,
    last_rotation,
)
from packages.connectors.secrets_manager.vault import (
    ForbiddenPathError,
    VaultMetadataClient,
    parse_policy,
    policies_with_read,
)
from packages.detection.rules import make_rule
from packages.detection.rules.secrets import SECRET_STALE_001
from packages.ingestion.normalizer import Normalizer

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
POLICIES = {
    "app-backend": 'path "secret/data/backend/*" { capabilities = ["read"] }',
    "ci-deployer": 'path "secret/data/+/*" {\n  capabilities = ["read", "list"]\n}',
    "auditor": 'path "secret/metadata/*" { capabilities = ["list"] }',
    "no-billing": 'path "secret/data/+/*" { capabilities = ["read"] }\n'
    'path "secret/data/billing-api/*" { capabilities = ["deny"] }',
}


def _meta(created: str, version: int = 1) -> dict:
    return {
        "current_version": version,
        "updated_time": created,
        "versions": {str(version): {"created_time": created}},
    }


SECRETS = [
    {"path": "backend/db-password", "metadata": _meta("2026-03-01T08:00:00.123456789Z")},
    {"path": "backend/jwt-signing-key", "metadata": _meta("2026-12-01T08:00:00Z", 4)},
    {"path": "billing-api/payment-key", "metadata": _meta("2026-11-20T08:00:00Z")},
    {"path": "orphan-at-root", "metadata": _meta("2025-01-01T00:00:00Z")},
]


def test_policy_parsing_and_vault_glob_semantics():
    assert parse_policy(POLICIES["ci-deployer"]) == [
        ("secret/data/+/*", frozenset({"read", "list"}))
    ]
    assert policies_with_read(POLICIES, "secret", "backend/db-password") == [
        "app-backend",
        "ci-deployer",
        "no-billing",
    ]
    # `deny` l'emporte ; `+` = un seul segment ; metadata ne donne pas la lecture de la valeur
    assert policies_with_read(POLICIES, "secret", "billing-api/payment-key") == ["ci-deployer"]


def test_last_rotation_reads_current_version_with_nanoseconds():
    assert last_rotation(SECRETS[0]["metadata"]) == datetime(
        2026, 3, 1, 8, 0, 0, 123456, tzinfo=UTC
    )


def test_grouping_by_application_flags_stale_secrets_over_threshold():
    groups, unassigned = group_by_application(SECRETS, POLICIES, "secret", 180.0, NOW)
    assert unassigned == ["orphan-at-root"]  # hors convention : jamais rattaché au hasard
    backend = next(g for g in groups if g["application"] == "backend")
    assert backend["secret_count"] == 2 and backend["stale_secret_count"] == 1
    assert backend["oldest_secret_age_days"] > 180
    stale = next(s for s in backend["secrets"] if s["stale"])
    assert stale["path"] == "secret/backend/db-password"
    assert "value" not in stale and "data" not in stale
    billing = next(g for g in groups if g["application"] == "billing-api")
    assert billing["stale_secret_count"] == 0


@pytest.mark.asyncio
async def test_client_lists_metadata_and_never_requests_secret_values():
    requested: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/v1/")
        requested.append((request.method, path))
        assert request.headers["X-Vault-Token"] == "scan"
        listing = {
            "secret/metadata/": ["backend/", "orphan-at-root"],
            "secret/metadata/backend/": ["db-password"],
            "sys/policies/acl": ["app-backend", "root"],
        }
        if request.method == "LIST":
            if path in listing:
                return httpx.Response(200, json={"data": {"keys": listing[path]}})
            return httpx.Response(404)
        if path.startswith("secret/metadata/"):
            return httpx.Response(200, json={"data": _meta("2026-01-01T00:00:00Z")})
        if path == "sys/policies/acl/app-backend":
            return httpx.Response(200, json={"data": {"policy": POLICIES["app-backend"]}})
        return httpx.Response(500)

    client = VaultMetadataClient(
        "http://vault:8201", "scan", transport=httpx.MockTransport(handler)
    )
    connector = SecretsManagerConnector("acmecorp", client, now=lambda: NOW)
    raws = await connector.pull_full()
    assert all("/data/" not in p for _, p in requested)  # critère : jamais une valeur
    assert ("GET", "sys/policies/acl/root") not in requested
    assert connector.unassigned_secrets == ["orphan-at-root"]
    ev = Normalizer().normalize(raws[0])[0]
    assert ev.node is None and ev.enrichment.key == "secrets"
    assert ev.enrichment.target.name == "backend" and ev.enrichment.target.normalize_name
    assert ev.enrichment.native == {
        "secret_count": 1,
        "stale_secret_count": 1,
        "oldest_secret_age_days": 357.5,
    }
    assert ev.enrichment.data["secrets"][0]["readable_by_policies"] == ["app-backend"]


def test_guard_refuses_data_paths():
    with pytest.raises(ForbiddenPathError):
        VaultMetadataClient._guard("secret/data/backend/db-password")


def test_secret_stale_rule_reads_the_enriched_property():
    assert "n.stale_secret_count > 0" in SECRET_STALE_001.cypher
    from unittest.mock import MagicMock

    session = MagicMock()
    session.run.return_value.data.return_value = [
        {
            "node_ids": ["servicenow:abc"],
            "node_names": ["backend"],
            "stale_secrets": 1,
            "oldest_age_days": 298.2,
        }
    ]
    finding = make_rule(SECRET_STALE_001)(session, "acmecorp")[0]
    assert finding.rule_id == "SECRET-STALE-001" and finding.metadata["stale_secrets"] == 1
