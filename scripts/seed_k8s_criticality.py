"""P3.2 bis (suite, cf. DEC-038) : one-shot qui pose une criticité DICT réelle
(axes I/C uniquement) sur les nœuds CONTAINER (pods Kubernetes) d'un tenant, à
partir des signaux techniques déjà collectés par le connecteur Kubernetes
(privileged, run_as_root, is_public_exposed). Ne touche jamais criticality_raw
ni les nœuds BUSINESS_PROCESS/BUSINESS_FUNCTION (cf. docstring de
packages/graph/criticality_seeder.py pour le pourquoi).

Usage :
    python scripts/seed_k8s_criticality.py --tenant acmecorp

Idempotent : relancer sur les mêmes pods reproduit le même résultat tant que
leurs attributs techniques n'ont pas changé.
"""

import argparse
import logging

from packages.graph.client import Neo4jClient
from packages.graph.criticality_seeder import seed_k8s_criticality

logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    driver = Neo4jClient.get_driver()
    with driver.session() as session:
        stats = seed_k8s_criticality(session, args.tenant)
    logger.info("Terminé : %s", stats)


if __name__ == "__main__":
    main()
