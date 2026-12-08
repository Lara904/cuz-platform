# sdk/cuz_connector_sdk/models.py
"""Copie découplée du schéma interne packages/core/models/events.RawEvent
(cf. docs/event-format.md du monorepo), republiée dans le SDK pour que les
connecteurs tiers produisent un format directement ingérable sans dépendance
sur le monorepo. EventType reprend les 6 valeurs réelles (pas seulement les
3 types NODE_*) : un connecteur tiers qui modélise des relations peut aussi
produire des EDGE_*."""

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel


class EventType(str, Enum):  # noqa: UP042 — StrEnum (3.11+) casserait requires-python >=3.10
    """SDK requires-python >=3.10 : str,Enum plutôt que StrEnum (3.11+),
    pour rester installable sur un Python 3.10. Mêmes valeurs, même
    comportement (coercion depuis une chaîne) que le StrEnum du monorepo."""

    NODE_CREATED = "NODE_CREATED"
    NODE_UPDATED = "NODE_UPDATED"
    NODE_DELETED = "NODE_DELETED"
    EDGE_CREATED = "EDGE_CREATED"
    EDGE_UPDATED = "EDGE_UPDATED"
    EDGE_DELETED = "EDGE_DELETED"


class RawEvent(BaseModel):
    """Produit par les connecteurs tiers — mêmes champs et mêmes types que
    packages.core.models.events.RawEvent côté monorepo."""

    event_id: str
    tenant_id: str
    source: str
    event_type: EventType
    timestamp: datetime
    raw_data: dict[str, Any]
    schema_version: str = "1.0"
