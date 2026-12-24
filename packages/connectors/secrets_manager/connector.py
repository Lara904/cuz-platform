# packages/connectors/secrets_manager/connector.py
"""P2.24 (DEC-053) : connecteur gestionnaire de secrets (HashiCorp Vault, KV v2).

Inventorie les chemins de secrets, leur dernière rotation et les policies qui permettent de
les lire, puis ENRICHIT l'application qui les consomme (pas de nouveau NodeType : un secret
n'est pas un actif, c'est une propriété de sécurité d'un actif existant -- plan).

Rattachement secret -> application : convention de nommage du chemin Vault, le premier
segment est le nom de l'application (`secret/billing-api/stripe-key` -> billing-api), comme
owner_linker en P1.6. Rapprochement par nom normalisé (DEC-053) ; un secret hors convention
ou une application introuvable est compté, jamais rattaché au hasard. Limite documentée.

Une seule information temporelle est utilisée : la date de création de la version courante
(= dernière rotation). Seuil de péremption : SECRET_STALE_DAYS (défaut 180, plan).
RÈGLE 1 : aucune écriture Neo4j ; aucune valeur de secret lue (cf. vault.py).
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from typing import Any

from packages.connectors.secrets_manager.vault import VaultMetadataClient, policies_with_read
from packages.core.interfaces.connector import IConnector
from packages.core.models.events import EventType, RawEvent

SOURCE = "secrets_manager"
DEFAULT_STALE_DAYS = 180.0


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    # Vault : RFC 3339 avec nanosecondes (2026-12-24T10:00:00.123456789Z)
    text = value.replace("Z", "+00:00")
    if "." in text:
        head, rest = text.split(".", 1)
        frac, _, tz = rest.partition("+")
        text = f"{head}.{frac[:6]}+{tz}" if tz else f"{head}.{frac[:6]}"
    return datetime.fromisoformat(text)


def last_rotation(metadata: dict[str, Any]) -> datetime | None:
    current = str(metadata.get("current_version", ""))
    version = (metadata.get("versions") or {}).get(current) or {}
    return _parse_ts(version.get("created_time") or metadata.get("updated_time"))


def group_by_application(
    secrets: list[dict[str, Any]],
    policies: dict[str, str],
    mount: str,
    stale_days: float,
    now: datetime,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Agrège par application (premier segment du chemin). Retourne (groupes, secrets hors
    convention, c.-à-d. à la racine du montage)."""
    groups: dict[str, dict[str, Any]] = {}
    unassigned: list[str] = []
    for item in secrets:
        path = item["path"]
        if "/" not in path:
            unassigned.append(path)
            continue
        app = path.split("/", 1)[0]
        rotated = last_rotation(item["metadata"])
        age = round((now - rotated).total_seconds() / 86400, 1) if rotated else None
        g = groups.setdefault(app, {"application": app, "secrets": []})
        g["secrets"].append(
            {
                "path": f"{mount}/{path}",
                "last_rotated": rotated.isoformat() if rotated else None,
                "age_days": age,
                "version": item["metadata"].get("current_version"),
                "readable_by_policies": policies_with_read(policies, mount, path),
                # rotation inconnue : ni périmé ni sain, signalé comme tel
                "stale": None if age is None else age > stale_days,
            }
        )
    out = []
    for g in groups.values():
        ages = [s["age_days"] for s in g["secrets"] if s["age_days"] is not None]
        out.append(
            {
                **g,
                "secret_count": len(g["secrets"]),
                "stale_secret_count": sum(1 for s in g["secrets"] if s["stale"]),
                "oldest_secret_age_days": max(ages) if ages else None,
                "stale_threshold_days": stale_days,
            }
        )
    return sorted(out, key=lambda g: g["application"]), sorted(unassigned)


class SecretsManagerConnector(IConnector):
    def __init__(
        self,
        tenant_id: str,
        client: VaultMetadataClient,
        stale_days: float = DEFAULT_STALE_DAYS,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        super().__init__(tenant_id, {"addr": client.addr, "mount": client.mount})
        self.client = client
        self.stale_days = stale_days
        self._now = now
        self.unassigned_secrets: list[str] = []

    async def test_connection(self) -> bool:
        await self.client.acl_policies()
        return True

    async def pull_full(self) -> list[RawEvent]:
        secrets = await self.client.secrets_metadata()
        policies = await self.client.acl_policies()
        groups, self.unassigned_secrets = group_by_application(
            secrets, policies, self.client.mount, self.stale_days, self._now()
        )
        return [self._wrap(g) for g in groups]

    async def subscribe_events(self) -> AsyncIterator[RawEvent]:
        while True:
            for event in await self.pull_full():
                yield event
            await asyncio.sleep(21600)

    def _wrap(self, group: dict[str, Any]) -> RawEvent:
        return RawEvent(
            event_id=str(uuid.uuid4()),
            tenant_id=self.tenant_id,
            source=SOURCE,
            event_type=EventType.NODE_UPDATED,
            timestamp=datetime.now(UTC),
            raw_data={"object_type": "application_secrets", "group": group},
        )
