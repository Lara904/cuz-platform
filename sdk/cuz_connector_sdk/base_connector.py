# sdk/cuz_connector_sdk/base_connector.py
"""SDK public, découplé du monorepo CUz : réexpose le contrat IConnector de
packages/core/interfaces/connector.py (RÈGLE 5), sans dépendance sur le
reste du code interne (Neo4j, Redpanda, etc.) --- un connecteur SDK ne fait
que produire des RawEvent ; c'est le pipeline CUz côté serveur qui les
consomme (RÈGLE 1 : aucune écriture directe dans Neo4j)."""

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator

from cuz_connector_sdk.models import RawEvent


class BaseConnector(ABC):
    """Toute implémentation tierce doit hériter de cette classe et
    implémenter les trois méthodes ci-dessous, exactement comme les
    connecteurs internes (ServiceNow, MinIO, Entra ID, Gitea, Kubernetes...).

    Contrat (identique à IConnector, cf. docs/connector-interface.md) :
      - test_connection() ne retourne jamais False silencieusement : elle
        lève une exception explicite si la source est inaccessible.
      - pull_full() est idempotent : deux appels identiques renvoient le
        même nombre d'événements, sans effet de bord sur la source.
      - subscribe_events() yield des RawEvent au fil de l'eau ; le
        connecteur gère lui-même ses reconnexions.
    """

    @abstractmethod
    async def test_connection(self) -> bool:
        """Vérifie que la source est accessible. Lève une exception
        explicite (ex. ConnectionError) si non --- ne jamais retourner
        False silencieusement."""
        ...

    @abstractmethod
    async def pull_full(self) -> list[RawEvent]:
        """Scan complet de la source. Retourne tous les RawEvent.
        Idempotent : même appel = mêmes events (ne pas modifier l'état)."""
        ...

    @abstractmethod
    def subscribe_events(self) -> AsyncIterator[RawEvent]:
        """Souscription aux événements temps réel (webhooks, polling, etc.).
        Yield des RawEvent au fur et à mesure de leur réception."""
        ...
