"""
setup_acme_vault.py — Scénario P2.24 (DEC-053) : secrets d'AcmeCorp dans le Vault SCANNÉ.

Crée, dans `acme-vault` (port 8201, mode dev, KV v2 monté sur `secret/`) :
- des secrets rangés par application (`secret/<application>/<nom>`), convention que le
  connecteur secrets_manager utilise pour les rattacher aux nœuds APPLICATION ;
- un secret hors convention (`secret/legacy-fax/smtp-password` : aucune application
  « legacy-fax » dans le graphe -> compté comme non rattaché, jamais deviné) ;
- des policies applicatives (qui peut lire quoi) ;
- la policy `cuz-secrets-reader` (infra/vault/policies) et un jeton périodique pour CUz,
  dont l'identifiant est CELUI que tu as mis dans .env (ACME_VAULT_SCAN_TOKEN) : le script
  n'affiche aucun secret et n'en invente aucun que tu ne connaisses déjà.

Les valeurs des secrets sont aléatoires et jamais affichées : seuls leurs chemins et leurs
dates comptent pour la détection. Idempotent (réexécuter remplace les versions courantes ;
utiliser --keep-existing pour ne pas créer de nouvelle version).

Limite : un secret de démonstration vient d'être créé, il a 0 jour. Pour voir
SECRET-STALE-001 se déclencher sans attendre 180 jours : SECRET_STALE_DAYS=0 au scan
(cf. docs/sources-exhaustivity.md). Le seuil de production reste 180 jours.

Prérequis : `docker compose -f infra/docker/docker-compose.yml up -d acme-vault`, et dans
.env : ACME_VAULT_ADDR=http://localhost:8201, ACME_VAULT_ROOT_TOKEN, ACME_VAULT_SCAN_TOKEN
(ex. `openssl rand -hex 24`).

    python tests/fixtures/setup_acme_vault.py
"""

import argparse
import os
import secrets
import sys
from pathlib import Path

import httpx
from dotenv import load_dotenv

load_dotenv()

ADDR = os.getenv("ACME_VAULT_ADDR", "http://localhost:8201").rstrip("/")
ROOT = os.getenv("ACME_VAULT_ROOT_TOKEN", "acme-dev-root-token")
SCAN_TOKEN = os.getenv("ACME_VAULT_SCAN_TOKEN", "")
READER_POLICY = Path(__file__).resolve().parents[2] / "infra/vault/policies/cuz-secrets-reader.hcl"

SECRETS = [
    "backend/db-password",
    "backend/jwt-signing-key",
    "billing-api/payment-provider-api-key",
    "auth-gateway/oidc-client-secret",
    "crm-core/ldap-bind-password",
    "data-pipeline/warehouse-credentials",
    "legacy-fax/smtp-password",
]
APP_POLICIES = {
    "app-backend": 'path "secret/data/backend/*" { capabilities = ["read"] }',
    "app-billing-api": 'path "secret/data/billing-api/*" { capabilities = ["read"] }',
    "app-auth-gateway": 'path "secret/data/auth-gateway/*" { capabilities = ["read"] }',
    # Pipeline CI : lit tous les secrets applicatifs (trop large, visible dans le graphe)
    "ci-deployer": 'path "secret/data/+/*" { capabilities = ["read", "list"] }',
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep-existing", action="store_true")
    args = parser.parse_args()
    if not SCAN_TOKEN:
        print("ACME_VAULT_SCAN_TOKEN absent de .env (ex. openssl rand -hex 24)", file=sys.stderr)
        return 2
    with httpx.Client(base_url=f"{ADDR}/v1", headers={"X-Vault-Token": ROOT}, timeout=15) as c:
        c.get("sys/health").raise_for_status()
        for path in SECRETS:
            exists = c.get(f"secret/metadata/{path}").status_code == 200
            if exists and args.keep_existing:
                continue
            r = c.post(f"secret/data/{path}", json={"data": {"value": secrets.token_urlsafe(24)}})
            r.raise_for_status()
        for name, hcl in APP_POLICIES.items():
            c.put(f"sys/policies/acl/{name}", json={"policy": hcl}).raise_for_status()
        c.put(
            "sys/policies/acl/cuz-secrets-reader",
            json={"policy": READER_POLICY.read_text(encoding="utf-8")},
        ).raise_for_status()
        lookup = c.post("auth/token/lookup", json={"token": SCAN_TOKEN})
        if lookup.status_code != 200:
            c.post(
                "auth/token/create",
                json={
                    "id": SCAN_TOKEN,
                    "policies": ["cuz-secrets-reader"],
                    "period": "768h",
                    "no_default_policy": True,
                    "display_name": "cuz-secrets-scanner",
                },
            ).raise_for_status()
    print(
        f"acme-vault prêt : {len(SECRETS)} secrets, {len(APP_POLICIES)} policies applicatives, "
        "jeton de scan CUz (policy cuz-secrets-reader). Aucune valeur affichée."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
