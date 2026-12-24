# packages/connectors/secrets_manager/vault.py
"""P2.24 (DEC-053) : lecture des MÉTADONNÉES d'un HashiCorp Vault (moteur KV v2).

Endpoints utilisés, et seulement ceux-là :
- `LIST {mount}/metadata/{path}`  : arborescence des secrets ;
- `GET  {mount}/metadata/{path}`  : versions et dates (created_time de la version courante =
  dernière rotation) ;
- `LIST sys/policies/acl` et `GET sys/policies/acl/{name}` : qui peut lire quoi.

JAMAIS `{mount}/data/...` : aucune valeur de secret ne transite par CUz (critère du plan,
vérifié par test). Policy Vault minimale : infra/vault/policies/cuz-secrets-reader.hcl.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

_PATH_STANZA = re.compile(r'path\s+"([^"]+)"\s*\{([^}]*)\}', re.MULTILINE)
_CAPS = re.compile(r"capabilities\s*=\s*\[([^\]]*)\]")
READ_CAPS = frozenset({"read", "sudo"})


class ForbiddenPathError(RuntimeError):
    pass


def parse_policy(hcl: str) -> list[tuple[str, frozenset[str]]]:
    """(motif de chemin, capacités) de chaque stanza `path`. Sous-ensemble HCL suffisant
    pour les policies ACL Vault (pas d'interprétation au-delà)."""
    out = []
    for pattern, body in _PATH_STANZA.findall(hcl):
        caps = _CAPS.search(body)
        values = (
            frozenset(c.strip().strip('"') for c in caps.group(1).split(","))
            if caps
            else frozenset()
        )
        out.append((pattern, frozenset(v for v in values if v)))
    return out


def _vault_glob_match(pattern: str, path: str) -> bool:
    """Sémantique Vault : `*` seulement en fin (correspondance de préfixe), `+` = exactement
    un segment de chemin."""
    prefix = pattern.endswith("*")
    body = pattern[:-1] if prefix else pattern
    regex = "/".join("[^/]+" if seg == "+" else re.escape(seg) for seg in body.split("/"))
    return re.fullmatch(regex + (".*" if prefix else ""), path) is not None


def policies_with_read(policies: dict[str, str], mount: str, secret_path: str) -> list[str]:
    """Policies donnant la lecture de la VALEUR du secret (`{mount}/data/{path}`). Un `deny`
    explicite sur le même chemin retire la policy (Vault : deny l'emporte)."""
    data_path = f"{mount}/data/{secret_path}"
    readers = []
    for name, hcl in sorted(policies.items()):
        stanzas = [(p, caps) for p, caps in parse_policy(hcl) if _vault_glob_match(p, data_path)]
        if not stanzas or any("deny" in caps for _, caps in stanzas):
            continue
        if any(caps & READ_CAPS for _, caps in stanzas):
            readers.append(name)
    return readers


class VaultMetadataClient:
    def __init__(
        self,
        addr: str,
        token: str,
        mount: str = "secret",
        namespace: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.addr = addr.rstrip("/")
        self.mount = mount.strip("/")
        self.token = token
        self.namespace = namespace
        self.transport = transport

    def _client(self) -> httpx.AsyncClient:
        headers = {"X-Vault-Token": self.token}
        if self.namespace:
            headers["X-Vault-Namespace"] = self.namespace
        return httpx.AsyncClient(
            base_url=f"{self.addr}/v1", timeout=30, headers=headers, transport=self.transport
        )

    @staticmethod
    def _guard(path: str) -> None:
        if "/data/" in f"/{path}/" and not path.startswith("sys/"):
            raise ForbiddenPathError(f"lecture d'une valeur de secret refusée : {path}")

    async def _list(self, client: httpx.AsyncClient, path: str) -> list[str]:
        self._guard(path)
        r = await client.request("LIST", path)
        if r.status_code == 404:  # dossier vide (Vault renvoie 404 sur LIST vide)
            return []
        r.raise_for_status()
        return list((r.json().get("data") or {}).get("keys") or [])

    async def _get(self, client: httpx.AsyncClient, path: str) -> dict[str, Any]:
        self._guard(path)
        r = await client.get(path)
        r.raise_for_status()
        return dict(r.json().get("data") or {})

    async def secrets_metadata(self) -> list[dict[str, Any]]:
        """Tous les secrets du montage : chemin + métadonnées (jamais la valeur)."""
        out: list[dict[str, Any]] = []
        async with self._client() as client:
            stack = [""]
            while stack:
                prefix = stack.pop()
                for key in await self._list(client, f"{self.mount}/metadata/{prefix}"):
                    if key.endswith("/"):
                        stack.append(prefix + key)
                        continue
                    meta = await self._get(client, f"{self.mount}/metadata/{prefix}{key}")
                    out.append({"path": prefix + key, "metadata": meta})
        return sorted(out, key=lambda s: s["path"])

    async def acl_policies(self) -> dict[str, str]:
        async with self._client() as client:
            names = await self._list(client, "sys/policies/acl")
            policies: dict[str, str] = {}
            for name in names:
                if name == "root":
                    continue
                policies[name] = str(
                    (await self._get(client, f"sys/policies/acl/{name}")).get("policy", "")
                )
        return policies
