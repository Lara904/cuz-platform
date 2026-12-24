# packages/detection/runner.py
import json
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from packages.connectors.cloud_detection.mapper import deduplicate_against_cypher_findings
from packages.detection.dedup import deduplicate
from packages.detection.gnn_anomalies import (
    NEIGHBORS_PER_FINDING,
    REGISTRY_NEIGHBORS_SOURCE,
    GnnDetectionResult,
    GraphNodeInfo,
    NeighborLookup,
    NeighborLookupResult,
    scores_to_findings,
)
from packages.detection.models import Finding
from packages.detection.opa_client import OPAClient, OPAError
from packages.detection.rules import (
    attack_path,
    cis,
    dora,
    iac,
    iac_tier1_extra,
    iam,
    network,
    secrets,
    shadow_it,
)
from packages.graph.client import Neo4jClient

logger = logging.getLogger(__name__)

ALL_RULE_MODULES = [
    network,
    iam,
    attack_path,
    dora,
    cis,
    iac,
    iac_tier1_extra,
    shadow_it,
    secrets,  # DEC-053 (P2.24)
]


class DetectionRunner:
    def __init__(self) -> None:
        self.driver = Neo4jClient.get_driver()

    def run_all(self, tenant_id: str) -> list[Finding]:
        """Tous les findings du tenant. Une détection dégradée est journalisée en ERREUR ; pour la connaître
        (et l'afficher), utiliser `run_all_with_status`."""
        return self.run_all_with_status(tenant_id)[0]

    def run_all_with_status(self, tenant_id: str) -> tuple[list[Finding], list[str]]:
        """(findings, erreurs). Une règle Cypher ou l'évaluation OPA qui échoue ne fait pas tomber les
        autres, mais n'est JAMAIS silencieuse : elle apparaît dans la liste d'erreurs, sans donnée interne
        (versions courtes, destinées à l'API). Un résultat sans erreur est un résultat complet."""
        findings: list[Finding] = []
        errors: list[str] = []
        with self.driver.session() as session:
            for module in ALL_RULE_MODULES:
                for rule_fn in module.RULES:
                    try:
                        findings.extend(rule_fn(session, tenant_id))
                    except Exception as e:
                        logger.error(
                            "tenant=%s règle %s en échec : %s", tenant_id, rule_fn.__name__, e
                        )
                        errors.append(f"règle {rule_fn.__name__} en échec")
        try:
            findings.extend(self.run_opa(tenant_id))
        except OPAError as e:
            logger.error("tenant=%s détection OPA dégradée : %s", tenant_id, e)
            findings.extend(e.partial_findings)  # ce qu'OPA a produit avant l'échec n'est pas perdu
            errors.append(f"OPA : {e.summary}")
        findings.extend(self.run_cloud_alerts(tenant_id, {f.rule_id for f in findings}))
        try:
            gnn = self.run_gnn_anomalies_with_notices(tenant_id)
            findings.extend(gnn.findings)
            errors.extend(gnn.notices)
        except Exception as e:
            logger.error("tenant=%s détection GNN dégradée : %s", tenant_id, e)
            errors.append("GNN : modèle ou stockage des modèles indisponible")
        self._fill_confidence(tenant_id, findings)
        return deduplicate(findings), errors

    def _fill_confidence(self, tenant_id: str, findings: list[Finding]) -> None:
        """confidence_score d'un finding = min des confidences de ses nœuds."""
        ids = sorted({node_id for f in findings for node_id in f.affected_nodes})
        if not ids:
            return
        with self.driver.session() as session:
            rows = session.run(
                "MATCH (n:CuzNode {tenant_id: $t}) WHERE n.id IN $ids "
                "RETURN n.id AS id, n.confidence_score AS c",
                t=tenant_id,
                ids=ids,
            ).data()
        confidence = {r["id"]: r["c"] for r in rows if r["c"] is not None}
        for finding in findings:
            scores = [confidence[n] for n in finding.affected_nodes if n in confidence]
            finding.confidence_score = min(scores) if scores else 0.0

    def run_cloud_alerts(self, tenant_id: str, known_rule_ids: set[str]) -> list[Finding]:
        """Alertes cloud (nœuds node_subtype='cloud_alert') → findings, après déduplication
        par rule_id avec les findings Cypher et OPA : un même rule_id n'apparaît qu'une fois."""
        with self.driver.session() as session:
            rows = session.run(
                "MATCH (n:CuzNode {tenant_id: $t, node_subtype: 'cloud_alert'}) "
                "RETURN n.id AS id, n.name AS name, n.attributes AS attributes",
                t=tenant_id,
            ).data()
        nodes = []
        for row in rows:
            attrs = _load_json(row["attributes"])
            nodes.append(_CloudAlert(id=row["id"], name=row["name"], attributes=attrs))
        kept = deduplicate_against_cypher_findings(nodes, known_rule_ids)
        findings: list[Finding] = []
        for alert in kept:
            severity = alert.attributes.get("severity")
            findings.append(
                Finding(
                    tenant_id=tenant_id,
                    rule_id=alert.attributes.get("rule_id") or "CLOUD-ALERT",
                    severity=severity
                    if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                    else "MEDIUM",
                    title=alert.name,
                    description=alert.attributes.get("description") or alert.name,
                    affected_nodes=[alert.id],
                    affected_node_names=[alert.name],
                    remediation_hint="Voir l'alerte dans Defender for Cloud (source : cloud_detection).",
                )
            )
        return findings

    def run_gnn_anomalies(self, tenant_id: str) -> list[Finding]:
        return self.run_gnn_anomalies_with_notices(tenant_id).findings

    def run_gnn_anomalies_with_notices(self, tenant_id: str) -> GnnDetectionResult:
        """P3.5 : findings ANOMALY-GNN-* depuis la version de modèle SERVIE (registre P3.4).

        Désactivé (aucun finding, aucune erreur) tant que CUZ_MODEL_STORE n'est pas configuré :
        c'est un choix de déploiement, pas une panne. Configuré mais inaccessible -> exception,
        remontée en erreur par run_all_with_status. Aucune version servie (tenant jamais
        entraîné) -> aucun finding, normal. Aucun import torch : lecture JSON seule.

        P3.6 : si Qdrant est configuré (QDRANT_URL), les 5 voisins latents des nœuds
        signalés viennent de l'index ANN (une requête groupée). Index désynchronisé de la
        version servie, ou injoignable -> repli sur neighbors.json de la même version,
        signalé dans les notices : un finding n'est jamais perdu pour une panne d'index."""
        registry = _gnn_registry()
        if registry is None:
            return GnnDetectionResult([])
        artifacts = registry.load_detection_artifacts(tenant_id)
        if artifacts is None:
            return GnnDetectionResult([])
        with self.driver.session() as session:
            rows = session.run(
                "MATCH (n:CuzNode {tenant_id: $t}) WHERE n.id IN $ids "
                "OPTIONAL MATCH (n)-[r:CUZ_EDGE]-(:CuzNode {tenant_id: $t}) "
                "RETURN n.id AS id, n.name AS name, n.node_type AS node_type, "
                "count(r) AS degree",
                t=tenant_id,
                ids=sorted(artifacts.scores),
            ).data()
        nodes = {
            r["id"]: GraphNodeInfo(
                id=r["id"],
                name=r["name"] or r["id"],
                node_type=r["node_type"],
                degree=int(r.get("degree") or 0),
            )
            for r in rows
            if r.get("node_type")
        }
        return scores_to_findings(
            tenant_id,
            artifacts.scores,
            nodes,
            neighbors=artifacts.neighbors,
            neighbor_lookup=_qdrant_neighbor_lookup(
                lambda: _gnn_vector_store(tenant_id),
                artifacts.version.version_id,
                artifacts.neighbors,
            ),
            model_version_id=artifacts.version.version_id,
            model_trained_at=artifacts.version.created_at,
        )

    def run_opa(self, tenant_id: str) -> list[Finding]:
        """Évalue les policies OPA sur tous les nœuds du tenant."""
        with self.driver.session() as session:
            rows = session.run(
                "MATCH (n:CuzNode {tenant_id: $t}) "
                "RETURN n.id AS id, n.tenant_id AS tenant_id, n.name AS name, "
                "n.node_type AS node_type, n.attributes AS attributes, "
                "n.tags AS tags, n.owner AS owner",
                t=tenant_id,
            ).data()
        nodes = [
            {
                "id": r["id"],
                "tenant_id": r["tenant_id"],
                "name": r["name"],
                "node_type": r["node_type"],
                "attributes": _load_json(r["attributes"]),
                "tags": _load_json(r["tags"]),
                "owner": r["owner"],
            }
            for r in rows
        ]
        return OPAClient().evaluate_nodes(nodes)


def _gnn_vector_store(tenant_id: str) -> Any:
    """Index Qdrant du tenant (P3.6), ou None si QDRANT_URL n'est pas configuré."""
    if not os.getenv("QDRANT_URL", "").strip():
        return None
    from packages.ml.vectorstore.sync import vector_store_from_env

    return vector_store_from_env(tenant_id)


def _qdrant_neighbor_lookup(
    store_factory: Callable[[], Any],
    served_version_id: str,
    registry_neighbors: dict[str, list[dict[str, Any]]],
) -> NeighborLookup:
    """Construit le client Qdrant au moment de la recherche (seulement s'il y a des
    nœuds signalés), dans le même try : dépendance absente, URL invalide ou serveur
    injoignable ne coûtent jamais les findings, seulement la source des voisins."""

    def lookup(node_ids: list[str]) -> NeighborLookupResult:
        try:
            store = store_factory()
            if store is None:  # QDRANT_URL non configuré : choix de déploiement, pas une panne
                return NeighborLookupResult(registry_neighbors, REGISTRY_NEIGHBORS_SOURCE)
            active = store.active_version_id()
            if active != served_version_id:
                return NeighborLookupResult(
                    registry_neighbors,
                    REGISTRY_NEIGHBORS_SOURCE,
                    f"GNN : index Qdrant désynchronisé (version indexée {active or 'aucune'}, "
                    f"version servie {served_version_id}) -- voisins lus depuis le registre",
                )
            # Marge au-delà de 5 : un voisin supprimé du graphe depuis l'entraînement est écarté
            found = store.nearest_many(node_ids, k=2 * NEIGHBORS_PER_FINDING)
        except Exception as e:  # noqa: BLE001 -- repli signalé, jamais silencieux
            logger.error("GNN : index Qdrant indisponible (%s), repli sur neighbors.json", e)
            return NeighborLookupResult(
                registry_neighbors,
                REGISTRY_NEIGHBORS_SOURCE,
                "GNN : index Qdrant indisponible -- voisins lus depuis le registre",
            )
        return NeighborLookupResult(
            {nid: [n.as_dict() for n in ns] for nid, ns in found.items()},
            f"index ANN Qdrant ({store.alias}, version {served_version_id})",
        )

    return lookup


def _gnn_registry() -> Any:
    """Registre des modèles GNN, ou None si CUZ_MODEL_STORE n'est pas configuré."""
    if not os.getenv("CUZ_MODEL_STORE"):
        return None
    from packages.ml.retraining.model_registry import ModelRegistry
    from packages.ml.retraining.object_store import object_store_from_env

    return ModelRegistry(object_store_from_env())


@dataclass(frozen=True)
class _CloudAlert:
    id: str
    name: str
    attributes: dict[str, Any]


def _load_json(raw: str | None) -> dict[str, Any]:
    try:
        value = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}
