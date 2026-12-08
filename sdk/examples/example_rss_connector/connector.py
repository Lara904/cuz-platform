# sdk/examples/example_rss_connector/connector.py
"""Connecteur exemple minimal : ingère un flux RSS de bulletins de sécurité
(ex. CERT-FR) et les transforme en RawEvent. Démontre le contrat minimal
attendu d'un connecteur SDK, testable sur un environnement vierge sans accès
au monorepo CUz."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import feedparser
from cuz_connector_sdk.base_connector import BaseConnector
from cuz_connector_sdk.models import EventType, RawEvent


class RSSSecurityBulletinConnector(BaseConnector):
    def __init__(self, tenant_id: str, feed_url: str):
        self.tenant_id = tenant_id
        self.feed_url = feed_url

    async def test_connection(self) -> bool:
        feed = feedparser.parse(self.feed_url)
        if feed.bozo:
            # Contrat IConnector/BaseConnector : jamais de False silencieux,
            # toujours une exception explicite (cf. docs/connector-interface.md).
            raise ConnectionError(
                f"Flux RSS illisible ({self.feed_url}) : {feed.get('bozo_exception')}"
            )
        return True

    async def pull_full(self) -> list[RawEvent]:
        feed = feedparser.parse(self.feed_url)
        events = []
        for entry in feed.entries:
            events.append(
                RawEvent(
                    event_id=str(uuid.uuid4()),
                    tenant_id=self.tenant_id,
                    source="rss_security_bulletin",
                    event_type=EventType.NODE_CREATED,
                    timestamp=datetime.now(UTC),
                    raw_data={
                        "title": entry.get("title"),
                        "link": entry.get("link"),
                        "published": entry.get("published"),
                    },
                )
            )
        return events

    async def subscribe_events(self) -> AsyncIterator[RawEvent]:
        import asyncio

        while True:
            for e in await self.pull_full():
                yield e
            await asyncio.sleep(3600)
