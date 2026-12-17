# packages/connectors/terraform/tests/test_terraform.py
import asyncio
import json
from pathlib import Path

import pytest

from packages.connectors.terraform.connector import DEFAULT_TFSTATE, TerraformConnector
from packages.connectors.terraform.mapper import TerraformMapper, load_resources
from packages.core.models.enums import NodeType
from packages.ingestion.normalizer import Normalizer

TENANT = "acmecorp"


def _state(tmp_path: Path, resources: list[dict]) -> Path:
    path = tmp_path / "state.tfstate"
    path.write_text(json.dumps({"version": 4, "resources": resources}), encoding="utf-8")
    return path


def test_pull_full_returns_one_event_per_instance():
    # 3 ressources P0 (frontend/backend/acmecorp-cold-backups) + 4 fixtures P2.10 bis (DEC-004)
    # (rôle inutilisé, règle SSH ouverte, certificat expiré, rôle admin permanent CIS-011)
    conn = TerraformConnector(TENANT, {"path": DEFAULT_TFSTATE})
    events = asyncio.run(conn.pull_full())
    assert len(events) == 7
    assert all(e.source == "terraform" and e.tenant_id == TENANT for e in events)


def test_mapper_bucket_node_has_scores_and_iac_tag():
    res = {
        "type": "minio_bucket",
        "name": "acmecorp-cold-backups",
        "attributes": {"bucket": "acmecorp-cold-backups"},
    }
    node = TerraformMapper(TENANT).map_resource(res)
    assert node.node_type == NodeType.STORAGE
    assert node.name == "acmecorp-cold-backups"
    assert node.tags["iac_managed"] == "true"
    assert node.confidence_score >= 0.7  # sous 0.7 → quarantaine
    assert 0.0 <= node.freshness_score <= 1.0


def test_mapper_ignores_unknown_resource_types():
    assert (
        TerraformMapper(TENANT).map_resource(
            {"type": "google_storage_bucket", "name": "x", "attributes": {}}
        )
        is None
    )


def test_load_resources_flattens_instances(tmp_path):
    path = _state(
        tmp_path,
        [
            {
                "type": "minio_bucket",
                "name": "b",
                "instances": [{"attributes": {"bucket": "b"}}, {"attributes": {"bucket": "b2"}}],
            }
        ],
    )
    assert len(load_resources(path)) == 2


def test_normalizer_produces_terraform_storage_node():
    conn = TerraformConnector(TENANT, {"path": DEFAULT_TFSTATE})
    raw = [
        e for e in asyncio.run(conn.pull_full()) if e.raw_data["resource"]["type"] == "minio_bucket"
    ][0]
    results = Normalizer().normalize(raw)
    assert len(results) == 1
    assert results[0].node.id == "terraform:minio_bucket.acmecorp-cold-backups"


def test_test_connection_fails_on_missing_file(tmp_path):
    conn = TerraformConnector(TENANT, {"path": tmp_path / "absent.tfstate"})
    with pytest.raises(FileNotFoundError):
        asyncio.run(conn.test_connection())


def test_test_connection_ok_on_fixture():
    assert asyncio.run(TerraformConnector(TENANT, {"path": DEFAULT_TFSTATE}).test_connection())


# ── P2.3 : drift IaC et baseline ─────────────────────────────────────────────

from packages.connectors.terraform.mapper import compute_drift  # noqa: E402


def test_compute_drift_detects_decommissioned_bucket():
    """AC.6 : acmecorp-cold-backups est déclaré en IaC mais absent du réel.

    DEC-021 : renommé depuis "acmecorp-archive" -- ce nom-là est, depuis P2.16, un vrai
    bucket MinIO réellement présent (retention_years posé via `mc tag set`), donc impropre
    à simuler une suppression hors IaC."""
    iac = {"acmecorp-data", "acmecorp-logs", "acmecorp-public", "acmecorp-cold-backups"}
    real = {"acmecorp-data", "acmecorp-logs", "acmecorp-public"}
    drift = compute_drift(iac, real)
    assert drift["resources_in_iac_but_missing_real"] == ["acmecorp-cold-backups"]
    assert drift["drift_count"] == 0


def test_compute_drift_flags_unmanaged_real_resource():
    drift = compute_drift({"a"}, {"a", "b", "c", "d"})
    assert drift["resources_not_in_iac"] == ["b", "c", "d"]
    assert drift["drift_rate_pct"] == 75.0


def test_compute_drift_rate_is_none_without_real_resources():
    assert compute_drift({"a"}, set())["drift_rate_pct"] is None


def test_state_path_read_from_environment(monkeypatch, tmp_path):
    state = tmp_path / "custom.tfstate"
    state.write_text('{"version": 4, "resources": []}', encoding="utf-8")
    monkeypatch.setenv("TERRAFORM_STATE_PATH", str(state))
    assert TerraformConnector(TENANT, {}).path == state


def test_aws_and_azure_types_are_mapped():
    mapper = TerraformMapper(TENANT)
    assert (
        mapper.map_resource(
            {"type": "aws_s3_bucket", "name": "b", "attributes": {"bucket": "b"}}
        ).node_type
        == NodeType.STORAGE
    )
    assert (
        mapper.map_resource({"type": "aws_instance", "name": "i", "attributes": {}}).node_type
        == NodeType.SERVER
    )


# ── P2.10 bis (DEC-004) : rôle IAM, règle réseau, certificat ────────────────────────────


def test_stale_iam_role_is_mapped_to_role_with_unused_flag():
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_iam_role",
            "name": "stale_admin_role",
            "attributes": {"name": "stale-admin-role", "last_used_date": "2026-05-01T00:00:00Z"},
        }
    )
    assert node.node_type == NodeType.ROLE
    assert node.name == "stale-admin-role"
    assert node.attributes["role_unused_90d"] is True
    assert node.attributes["role_unused_days"] > 90


def test_recently_used_iam_role_is_not_flagged_unused():
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_iam_role",
            "name": "active_role",
            "attributes": {"name": "active-role", "last_used_date": "2026-11-01T00:00:00Z"},
        }
    )
    assert node.attributes["role_unused_90d"] is False


def test_permanent_admin_role_is_mapped_with_is_admin_and_permanent():
    # CIS-011 : is_admin/permanent sont passés tels quels (convention fixture, pas de calcul)
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_iam_role",
            "name": "permanent_admin_role",
            "attributes": {"name": "permanent-admin-role", "is_admin": True, "permanent": True},
        }
    )
    assert node.node_type == NodeType.ROLE
    assert node.name == "permanent-admin-role"
    assert node.attributes["is_admin"] is True
    assert node.attributes["permanent"] is True


def test_role_without_is_admin_or_permanent_does_not_get_those_keys():
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_iam_role",
            "name": "stale_admin_role",
            "attributes": {"name": "stale-admin-role", "last_used_date": "2026-05-01T00:00:00Z"},
        }
    )
    assert "is_admin" not in node.attributes
    assert "permanent" not in node.attributes


def test_ssh_open_security_group_rule_is_mapped_to_network_with_both_flags():
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_security_group_rule",
            "name": "ssh_open_world",
            "attributes": {
                "from_port": 22,
                "to_port": 22,
                "protocol": "tcp",
                "cidr_blocks": ["0.0.0.0/0"],
            },
        }
    )
    assert node.node_type == NodeType.NETWORK
    assert node.attributes["port_22_exposed"] is True
    assert node.attributes["is_public"] is True


def test_security_group_rule_restricted_to_a_private_cidr_is_not_flagged_public():
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_security_group_rule",
            "name": "ssh_bastion_only",
            "attributes": {
                "from_port": 22,
                "to_port": 22,
                "protocol": "tcp",
                "cidr_blocks": ["10.0.0.0/8"],
            },
        }
    )
    assert node.attributes["port_22_exposed"] is True
    assert node.attributes["is_public"] is False


def test_security_group_rule_for_another_port_is_not_flagged_ssh_exposed():
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_security_group_rule",
            "name": "https_open",
            "attributes": {
                "from_port": 443,
                "to_port": 443,
                "protocol": "tcp",
                "cidr_blocks": ["0.0.0.0/0"],
            },
        }
    )
    assert node.attributes["port_22_exposed"] is False


def test_expired_certificate_is_mapped_to_certificate_with_expired_flag():
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_acm_certificate",
            "name": "expired_cert",
            "attributes": {
                "domain_name": "legacy.acmecorp.local",
                "not_after": "2026-01-01T00:00:00Z",
            },
        }
    )
    assert node.node_type == NodeType.CERTIFICATE
    assert node.name == "legacy.acmecorp.local"
    assert node.attributes["cert_expired"] is True


def test_valid_certificate_is_not_flagged_expired():
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_acm_certificate",
            "name": "valid_cert",
            "attributes": {"domain_name": "acmecorp.local", "not_after": "2099-01-01T00:00:00Z"},
        }
    )
    assert node.attributes["cert_expired"] is False


# ── DEC-044 : couverture CIS-002 / CIS-007 / CIS-010 ─────────────────────────


def _sg(from_port: int, to_port: int, protocol: str = "tcp", cidrs=("0.0.0.0/0",)):
    return TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_security_group_rule",
            "name": "rule",
            "attributes": {
                "from_port": from_port,
                "to_port": to_port,
                "protocol": protocol,
                "cidr_blocks": list(cidrs),
            },
        }
    )


def test_ssh_rule_is_also_a_critical_port_exposure():
    node = _sg(22, 22)
    assert node.attributes["critical_port_exposed"] is True
    assert node.attributes["critical_ports"] == [22]


def test_database_port_range_is_a_critical_port_exposure():
    node = _sg(3300, 5500)
    assert node.attributes["critical_port_exposed"] is True
    assert node.attributes["critical_ports"] == [3306, 3389, 5432]
    assert node.attributes["port_22_exposed"] is False


def test_https_only_rule_is_not_a_critical_port_exposure():
    assert _sg(443, 443).attributes["critical_port_exposed"] is False


def test_udp_rule_on_a_critical_port_number_is_not_flagged():
    assert _sg(3389, 3389, protocol="udp").attributes["critical_port_exposed"] is False


def test_all_protocols_rule_covering_rdp_is_flagged():
    assert _sg(0, 65535, protocol="-1").attributes["critical_port_exposed"] is True


def test_db_instance_without_backups_is_flagged():
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_db_instance",
            "name": "billing",
            "attributes": {"identifier": "db-billing", "backup_retention_period": 0},
        }
    )
    assert node.node_type == NodeType.DATABASE
    assert node.name == "db-billing"
    assert node.attributes["backup_configured"] is False


def test_db_instance_with_backups_is_not_flagged():
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_db_instance",
            "name": "billing",
            "attributes": {"identifier": "db-billing", "backup_retention_period": 7},
        }
    )
    assert node.attributes["backup_configured"] is True
    assert node.attributes["backup_retention_days"] == 7


def test_db_instance_without_retention_attribute_gets_no_backup_flag():
    """Jamais un False deviné : sans l'attribut source, la règle ne doit pas matcher."""
    node = TerraformMapper(TENANT).map_resource(
        {"type": "aws_db_instance", "name": "billing", "attributes": {"identifier": "db"}}
    )
    assert "backup_configured" not in node.attributes


def test_plaintext_password_in_state_is_flagged_by_key_name_only():
    node = TerraformMapper(TENANT).map_resource(
        {
            "type": "aws_db_instance",
            "name": "billing",
            "attributes": {
                "identifier": "db-billing",
                "backup_retention_period": 7,
                "password": "S3cr3t-Do-Not-Leak",
            },
        }
    )
    assert node.attributes["plaintext_secret"] is True
    assert node.attributes["plaintext_secret_keys"] == ["password"]
    assert "S3cr3t-Do-Not-Leak" not in json.dumps(node.attributes)


def test_resource_without_secret_attribute_is_explicitly_not_flagged():
    node = _sg(443, 443)
    assert node.attributes["plaintext_secret"] is False
    assert "plaintext_secret_keys" not in node.attributes
