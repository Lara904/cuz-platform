"""Fixtures P3.6.

- `memory_client` : VRAI moteur Qdrant embarqué dans le client (`QdrantClient(":memory:")`),
  pas un mock -- alias, upsert, recherche par id, filtres : la même API que le serveur.
  Tourne partout, CI comprise.
- `live_client` : le serveur Qdrant configuré (QDRANT_URL, défaut http://localhost:6333,
  conteneur cuz-qdrant de docker-compose). Test ignoré, raison affichée, s'il est
  injoignable ; CUZ_REQUIRE_LIVE=1 transforme l'absence en échec (même convention que
  packages/connectors/conftest.py). Les tests live n'utilisent que des tenants jetables
  préfixés `p36-live-` et les suppriment à la fin.
"""

import os
import socket
from urllib.parse import urlparse

import pytest
from qdrant_client import QdrantClient


def _live_url() -> str:
    return os.getenv("QDRANT_URL") or "http://localhost:6333"


def _unreachable_reason() -> str | None:
    parsed = urlparse(_live_url())
    host, port = parsed.hostname or "localhost", parsed.port or 6333
    try:
        socket.create_connection((host, port), timeout=2).close()
        return None
    except OSError as exc:
        return f"qdrant injoignable ({host}:{port}) : {type(exc).__name__}"


@pytest.fixture
def memory_client() -> QdrantClient:
    return QdrantClient(":memory:")


@pytest.fixture
def live_client() -> QdrantClient:
    reason = _unreachable_reason()
    if reason is not None:
        if os.getenv("CUZ_REQUIRE_LIVE") == "1":
            pytest.fail(f"{reason} — CUZ_REQUIRE_LIVE=1", pytrace=False)
        pytest.skip(f"{reason} — test live ignoré")
    return QdrantClient(
        url=_live_url(), api_key=os.getenv("QDRANT_API_KEY") or None, check_compatibility=False
    )
