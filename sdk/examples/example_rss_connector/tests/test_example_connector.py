# sdk/examples/example_rss_connector/tests/test_example_connector.py
from unittest.mock import MagicMock, patch

import pytest

from example_rss_connector.connector import RSSSecurityBulletinConnector


@pytest.mark.asyncio
async def test_connector_implements_base_connector_contract():
    from cuz_connector_sdk.base_connector import BaseConnector

    conn = RSSSecurityBulletinConnector(tenant_id="acmecorp", feed_url="https://example.com/feed.xml")
    assert isinstance(conn, BaseConnector)


@pytest.mark.asyncio
async def test_pull_full_produces_valid_raw_events():
    conn = RSSSecurityBulletinConnector(tenant_id="acmecorp", feed_url="https://example.com/feed.xml")
    fake_feed = MagicMock()
    fake_feed.entries = [
        {"title": "CVE-2024-XXXX publiée", "link": "https://cert.fr/x", "published": "2026-10-01"}
    ]
    with patch("feedparser.parse", return_value=fake_feed):
        events = await conn.pull_full()
    assert len(events) == 1
    assert events[0].tenant_id == "acmecorp"
    assert events[0].source == "rss_security_bulletin"
    assert events[0].event_type == "NODE_CREATED"


@pytest.mark.asyncio
async def test_test_connection_raises_on_malformed_feed():
    """Contrat IConnector/BaseConnector : test_connection() ne retourne
    jamais False silencieusement, elle lève toujours une exception
    explicite si la source est inaccessible ou illisible."""
    conn = RSSSecurityBulletinConnector(tenant_id="acmecorp", feed_url="https://example.com/broken.xml")
    fake_feed = MagicMock()
    fake_feed.bozo = 1
    fake_feed.get.return_value = "not well-formed (invalid token)"
    with patch("feedparser.parse", return_value=fake_feed):
        with pytest.raises(ConnectionError):
            await conn.test_connection()


@pytest.mark.asyncio
async def test_test_connection_returns_true_on_valid_feed():
    conn = RSSSecurityBulletinConnector(tenant_id="acmecorp", feed_url="https://example.com/feed.xml")
    fake_feed = MagicMock()
    fake_feed.bozo = 0
    with patch("feedparser.parse", return_value=fake_feed):
        assert await conn.test_connection() is True
