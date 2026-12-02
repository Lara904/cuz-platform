# scripts/check_dora_graph.py
"""Script de diagnostic DEC-012 : verifie l'etat reel du scenario DORA/CMDB
(node_type, criticality_raw, aretes DEPENDS_ON) et execute directement la
regle DORA-CONCENTRATION-001 pour voir si un Finding en sort.

Recree le 2026-12-02 : l'original vivait dans /tmp/check_dora_graph.py, qui a
ete vide par un redemarrage de la machine (/tmp n'est pas persistant). Mis
desormais dans scripts/ pour eviter que ca se reproduise -- a committer si tu
veux le garder durablement, ou au moins le laisser en local hors /tmp.
"""
from packages.detection.rules.dora import DORA_CONCENTRATION_001
from packages.graph.client import Neo4jClient

TENANT = "acmecorp"

CRITICAL_SERVICES = [
    "Acme-Billing-Core",
    "Acme-Payroll-Processing",
    "Acme-Customer-Portal",
]


def main() -> None:
    driver = Neo4jClient.get_driver()
    with driver.session() as session:
        print("=== Le nœud Acme-Payment-SaaS existe-t-il, et avec quel node_type ? ===")
        res = session.run(
            "MATCH (n:CuzNode {tenant_id: $tenant_id, name: 'Acme-Payment-SaaS'}) "
            "RETURN n.id, n.node_type, n.name",
            tenant_id=TENANT,
        )
        for r in res:
            print(" ", dict(r))

        print()
        print(
            "=== Les 3 fonctions métier critiques existent-elles, "
            "avec quel node_type et criticality_raw ? ==="
        )
        res = session.run(
            "MATCH (n:CuzNode {tenant_id: $tenant_id}) WHERE n.name IN $names "
            "RETURN n.id, n.node_type, n.name, n.criticality_raw",
            tenant_id=TENANT,
            names=CRITICAL_SERVICES,
        )
        for r in res:
            print(" ", dict(r))

        print()
        print("=== Arêtes sortantes réelles depuis Acme-Payment-SaaS (tous types) ===")
        res = session.run(
            "MATCH (n:CuzNode {tenant_id: $tenant_id, name: 'Acme-Payment-SaaS'})"
            "-[r:CUZ_EDGE]->(m) "
            "RETURN r.edge_type AS edge_type, m.name AS target_name, "
            "m.node_type AS target_type, m.criticality_raw AS criticality",
            tenant_id=TENANT,
        )
        for r in res:
            print(" ", dict(r))

        print()
        print("=== Exécution réelle de DORA-CONCENTRATION-001 ===")
        res = session.run(DORA_CONCENTRATION_001.cypher, tenant_id=TENANT)
        rows = [dict(r) for r in res]
        if rows:
            for r in rows:
                print(" ", r)
        else:
            print("  Aucune ligne retournée -- pas de Finding.")


if __name__ == "__main__":
    main()
