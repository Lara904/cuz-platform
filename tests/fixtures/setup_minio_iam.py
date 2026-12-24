"""
setup_minio_iam.py — Scénario AC.8 « OAuth tiers vers données PII » (OAUTH-LATERAL-001), DEC-049.

Le scénario d'origine (jeton Gitea de svc-pipeline) ne pouvait rien produire : un jeton
Gitea ne donne aucun accès à MinIO, aucune source ne pouvait donc relier svc-pipeline au
bucket. Version réelle, scannable par le connecteur MinIO :

    compte MinIO svc-pipeline  --HAS_ROLE-->  policy acmecorp-public-read
                                                 --ALLOWS-->  bucket acmecorp-public
                                                              (clients_pii.csv, contains_pii=true)

Idempotent. Aucun secret affiché : la clé de svc-pipeline n'est utilisée par personne
(seule son existence et ses droits comptent pour la détection).

Prérequis : MINIO_ENDPOINT, MINIO_USER, MINIO_PASSWORD (compte root MinIO) dans .env,
bucket acmecorp-public créé (AC.2).

    python tests/fixtures/setup_minio_iam.py
"""

import json
import os
import secrets
import sys
import tempfile

from dotenv import load_dotenv
from minio import Minio, MinioAdmin
from minio.commonconfig import Tags
from minio.credentials.providers import StaticProvider

load_dotenv()

ENDPOINT = os.getenv("MINIO_ENDPOINT", "localhost:9000")
ACCESS = os.getenv("MINIO_USER", "acmeadmin")
SECRET = os.getenv("MINIO_PASSWORD", "")
BUCKET = "acmecorp-public"
USER = "svc-pipeline"
POLICY = "acmecorp-public-read"
POLICY_DOC = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{BUCKET}", f"arn:aws:s3:::{BUCKET}/*"],
        }
    ],
}


def main() -> None:
    client = Minio(ENDPOINT, access_key=ACCESS, secret_key=SECRET, secure=False)
    admin = MinioAdmin(endpoint=ENDPOINT, credentials=StaticProvider(ACCESS, SECRET), secure=False)

    if not client.bucket_exists(BUCKET):
        sys.exit(f"❌ bucket {BUCKET} absent : lancer d'abord AC.2 (guide AcmeCorp)")

    # Tag PII sur le bucket (AC.2 §4.2), sans écraser les autres tags
    tags = client.get_bucket_tags(BUCKET) or Tags.new_bucket_tags()
    tags["contains_pii"] = "true"
    client.set_bucket_tags(BUCKET, tags)
    print(f"  ✅ tag contains_pii=true sur {BUCKET}")

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(POLICY_DOC, f)
    admin.policy_add(POLICY, policy_file=f.name)
    os.unlink(f.name)
    print(f"  ✅ policy {POLICY} (lecture seule sur {BUCKET})")

    users = json.loads(admin.user_list() or "{}")
    if USER not in users:
        admin.user_add(USER, secrets.token_urlsafe(32))
        print(f"  ✅ utilisateur MinIO {USER} créé")
    else:
        print(f"  ⚠️  utilisateur MinIO {USER} (existe déjà)")

    attached = [p.strip() for p in (users.get(USER, {}).get("policyName") or "").split(",") if p]
    if POLICY not in attached:
        admin.attach_policy([POLICY], user=USER)
    print(f"  ✅ {POLICY} attachée à {USER}")
    print(
        "\nRelancer ensuite : python scripts/run_scan.py  (OAUTH-LATERAL-001 attendu sur svc-pipeline)"
    )


if __name__ == "__main__":
    main()
