# sdk/cuz_connector_sdk/__init__.py
"""cuz-connector-sdk — SDK public pour écrire des connecteurs CUz tiers.

Découplé du monorepo CUz : aucune dépendance sur packages/* (Neo4j, Redpanda,
etc.). Un connecteur tiers n'a besoin que de ce package pour produire des
RawEvent conformes au format attendu par le pipeline CUz (cf. docs/implementation-guide.md).
"""

from cuz_connector_sdk.base_connector import BaseConnector
from cuz_connector_sdk.models import EventType, RawEvent

__version__ = "1.0.0"

__all__ = ["BaseConnector", "EventType", "RawEvent", "__version__"]
