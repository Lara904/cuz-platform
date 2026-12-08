# Guide d'implémentation — cuz-connector-sdk

Ce guide s'adresse à un développeur tiers (partenaire, client) qui écrit un
connecteur CUz **sans accès au monorepo** `cuz-platform`. Il documente le
contrat `BaseConnector`, le format `RawEvent`, et le flux attendu entre un
connecteur et le pipeline CUz.

---

## Installation

```bash
pip install -e sdk/                    # SDK seul (pydantic uniquement)
pip install -e "sdk/[dev,examples]"    # + dépendances pour lancer les tests du SDK et de l'exemple
```

`cuz-connector-sdk` n'a qu'une seule dépendance obligatoire : `pydantic>=2.0`.
Il n'importe rien de `packages/*` (pas de Neo4j, pas de Redpanda, pas de
FastAPI) — un connecteur tiers peut tourner dans n'importe quel environnement
Python ≥3.10, isolé du reste de CUz.

---

## Le contrat `BaseConnector`

Tout connecteur tiers hérite de `BaseConnector` et implémente ses trois
méthodes, exactement comme les connecteurs internes (ServiceNow, MinIO,
Entra ID, Gitea, Kubernetes...) héritent de `IConnector` côté monorepo :

```python
from cuz_connector_sdk.base_connector import BaseConnector
from cuz_connector_sdk.models import RawEvent


class MyConnector(BaseConnector):
    async def test_connection(self) -> bool: ...
    async def pull_full(self) -> list[RawEvent]: ...
    def subscribe_events(self): ...  # async generator (yield des RawEvent)
```

| Méthode | Comportement attendu |
|---|---|
| `test_connection()` | Retourne `True` si la source est accessible. **Ne retourne jamais `False` silencieusement** : lève une exception explicite (ex. `ConnectionError`) si la source est inaccessible, mal configurée ou illisible. |
| `pull_full()` | Scan complet de la source. Retourne une `list[RawEvent]`, vide si la source l'est. **Idempotent** : deux appels identiques renvoient le même nombre d'événements. Aucun effet de bord sur la source. |
| `subscribe_events()` | `AsyncIterator[RawEvent]` qui yield au fil des événements (webhook, polling, watch...). Boucle jusqu'à annulation. Le connecteur gère lui-même ses reconnexions. |

Ce contrat est identique à celui d'`IConnector` côté monorepo
(`packages/core/interfaces/connector.py`, documenté dans
`docs/connector-interface.md`) : un connecteur SDK validé répond aux mêmes
critères qu'un connecteur interne, ce qui permet de le rapatrier dans
`packages/connectors/` sans réécriture si CUz décide un jour de l'internaliser.

---

## Le format `RawEvent`

```python
class RawEvent(BaseModel):
    event_id: str            # UUID unique de l'événement
    tenant_id: str            # Isolation multi-tenant
    source: str                # Identifiant de la source, ex. "rss_security_bulletin"
    event_type: EventType    # NODE_CREATED | NODE_UPDATED | NODE_DELETED
                               # | EDGE_CREATED | EDGE_UPDATED | EDGE_DELETED
    timestamp: datetime        # Horodatage UTC de l'événement
    raw_data: dict[str, Any]  # Données brutes de la source, format libre
    schema_version: str = "1.0"
```

- Un `RawEvent` ne contient que des données **brutes**, non transformées. La
  normalisation (construction d'un `CuzNode`/`CuzEdge`) est faite côté
  serveur, jamais par le connecteur.
- `event_type` est un `EventType` (chaîne contrainte), pas une chaîne libre —
  la plupart des connecteurs ne produisent que des `NODE_*` (création/mise à
  jour/suppression d'un actif), mais un connecteur qui modélise des relations
  entre actifs peut aussi produire des `EDGE_*`.
- Chaque `RawEvent` **doit porter le `tenant_id`** du connecteur. Aucun
  événement cross-tenant n'est accepté par le pipeline.

---

## Le flux attendu

```
Connecteur tiers (BaseConnector) → RawEvent → publication → Normalizer CUz → Neo4j
```

Un connecteur SDK ne fait **que produire** des `RawEvent` : il ne les publie
jamais directement sur un topic Kafka/Redpanda et n'écrit jamais dans Neo4j —
c'est le pipeline CUz côté serveur qui consomme ces événements, les normalise
et les écrit dans le graphe (même principe que RÈGLE 1 pour les connecteurs
internes : aucune écriture directe).

### ⚠️ Limite actuelle — pas encore d'API d'ingestion publique

Le mécanisme de **publication** d'un `RawEvent` produit par un connecteur SDK
vers `cuz.raw.{tenant_id}` n'est, à ce jour, **pas encore exposé en dehors du
monorepo**. Ce qui existe réellement dans `cuz-platform` au moment de la
rédaction de ce guide :

- `packages/ingestion/producer.py` (`EventProducer`) publie directement sur
  Kafka/Redpanda — nécessite d'être exécuté dans le monorepo, avec un accès
  réseau à Redpanda. Ce n'est pas utilisable par un connecteur tiers isolé.
- `POST /api/v1/webhooks/gitea` (`services/api/routers/webhooks.py`) est un
  webhook HTTP authentifié, mais **spécifique à Gitea** : il ne généralise
  pas à un `RawEvent` arbitraire produit par un connecteur SDK quelconque.

Il n'existe aujourd'hui **aucun endpoint HTTP public générique** du type
`POST /api/v1/tenants/{tenant_id}/ingest/events` qui accepterait un
`RawEvent` signé/authentifié venant d'un connecteur tiers. C'est un écart
assumé entre l'objectif de ce guide (« publication... via l'API d'ingestion
publique ») et l'état réel du code — voir DEC-013 dans `Decisions.md` pour le
détail et le suivi. Concrètement, pour faire fonctionner un connecteur SDK
de bout en bout aujourd'hui, deux options :

1. **Court terme (contournement)** : exécuter le connecteur dans un
   processus ayant accès au réseau Redpanda du tenant et appeler
   `packages.ingestion.producer.EventProducer` directement avec les
   `RawEvent` produits par le connecteur SDK. Cela perd l'avantage « sans
   accès au monorepo », mais fonctionne dès aujourd'hui.
2. **Moyen terme (à construire)** : une API d'ingestion HTTP publique et
   authentifiée (candidate naturelle pour P3.13 « SDK connecteur public V2 »,
   ou à avancer plus tôt si un partenaire en a besoin avant). Tant qu'elle
   n'existe pas, ne pas présenter le SDK comme utilisable en production par
   un tiers complètement extérieur au monorepo.

---

## Écrire et tester un connecteur — exemple

Voir `sdk/examples/example_rss_connector/` pour un exemple complet : un
connecteur qui lit un flux RSS de bulletins de sécurité (ex. CERT-FR) et
produit un `RawEvent` par entrée.

```bash
pip install -e "sdk/[dev,examples]"
pytest sdk/examples/example_rss_connector/tests/ -v
```

Points à retenir en écrivant un nouveau connecteur :

- Ne jamais retourner `False` depuis `test_connection()` : lever une
  exception explicite.
- `pull_full()` doit être idempotent — ne pas modifier l'état de la source
  (ne pas marquer les éléments comme "lus", par exemple).
- Chaque `RawEvent` doit porter le `tenant_id` du connecteur et un
  `event_id` unique (UUID recommandé).
- Garder `raw_data` au plus près de la source (pas de transformation
  métier) : c'est le rôle du Normalizer côté serveur, pas du connecteur.
