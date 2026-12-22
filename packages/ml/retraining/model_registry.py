"""P3.4 : registre versionné des modèles DOMINANT, 1 version par tenant et par
date d'entraînement, dans un stockage objet (object_store.py).

Organisation des objets (une version = un préfixe immuable, jamais réécrit) :

    models/{tenant_id}/versions/{version_id}/model.pt       poids (state_dict)
    models/{tenant_id}/versions/{version_id}/scores.json    scores des nœuds RÉELS
    models/{tenant_id}/versions/{version_id}/neighbors.json 5 voisins latents par nœud réel (P3.5)
    models/{tenant_id}/versions/{version_id}/manifest.json  métadonnées -- écrit EN DERNIER
    models/{tenant_id}/CURRENT.json                         pointeur vers la version servie

Bascule v1 -> v2 sans interruption de service :
1. v2 est entraînée et écrite pendant que v1 reste servie (CURRENT.json -> v1) ;
2. `manifest.json` est écrit en dernier : une version sans manifest (upload
   interrompu, job tué) n'est jamais listée ni chargeable ;
3. la promotion est UN SEUL PUT de CURRENT.json (atomique, cf. object_store.py) :
   un lecteur voit v1 ou v2, jamais un état intermédiaire ;
4. v1 reste dans le stockage : rollback = re-pointer CURRENT.json.

`version_id` = horodatage UTC `YYYYMMDDTHHMMSSZ` (tri lexicographique = tri
chronologique). Écart assumé par rapport à « 1 version par tenant par date » :
la granularité est la seconde, pas le jour -- un réentraînement forcé le même
jour après un changement de graphe important ne doit pas écraser la version du
matin (une version est immuable).

Chargement des poids : `torch.load(..., weights_only=True)` -- jamais de
désérialisation pickle arbitraire d'un objet lu depuis un stockage réseau.
"""

from __future__ import annotations

import io
import json
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field

from packages.ml.retraining.object_store import ObjectStore

if TYPE_CHECKING:
    import torch

# torch/pygod importés à la demande (save_version/load) : l'API (services/api,
# image sans torch) lit les manifests via ce module sans tirer torch.

# tenant_id compose une clé d'objet : jamais de "/" ni de ".." (pas de sortie
# du préfixe d'un tenant vers celui d'un autre).
_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
_VERSION_ID_RE = re.compile(r"^\d{8}T\d{6}Z$")


class ModelVersion(BaseModel):  # type: ignore[misc, unused-ignore]
    tenant_id: str
    version_id: str
    created_at: datetime
    trigger: str  # initial | graph_size_change | weekly | manual
    trigger_detail: str = ""
    # Taille du graphe RÉEL au moment de l'entraînement : base de la règle des 5 %
    real_node_count: int
    real_edge_count: int
    synthetic_node_count: int
    in_dim: int
    hid_dim: int
    num_layers: int
    dropout: float = 0.0
    epochs: int
    final_loss: float
    auc_roc: float | None = None
    auc_num_positive: int | None = None
    auc_min_severity: str | None = None
    evaluation_error: str | None = None
    training_seconds: float = 0.0
    extra: dict[str, Any] = Field(default_factory=dict)

    @property
    def graph_size(self) -> int:
        return self.real_node_count + self.real_edge_count


class DetectionArtifacts(BaseModel):  # type: ignore[misc, unused-ignore]
    """Ce dont la détection (P3.5) a besoin, sans torch : scores bruts et voisins
    latents de la version servie. `neighbors` vide pour une version antérieure à P3.5."""

    version: ModelVersion
    scores: dict[str, float]
    neighbors: dict[str, list[dict[str, Any]]]


class LoadedModel(BaseModel):  # type: ignore[misc, unused-ignore]
    model_config = {"arbitrary_types_allowed": True}

    version: ModelVersion
    model: Any  # DOMINANTBase en mode eval()
    scores: dict[str, float]


def validate_tenant_id(tenant_id: str) -> str:
    if not _TENANT_ID_RE.match(tenant_id):
        raise ValueError(f"tenant_id invalide pour une clé de stockage : {tenant_id!r}")
    return tenant_id


def validate_version_id(version_id: str) -> str:
    if not _VERSION_ID_RE.match(version_id):
        raise ValueError(f"version_id invalide (attendu YYYYMMDDTHHMMSSZ) : {version_id!r}")
    return version_id


def new_version_id(now: datetime | None = None) -> str:
    return (now or datetime.now(UTC)).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


class VersionAlreadyExistsError(RuntimeError):
    pass


class VersionNotFoundError(LookupError):
    pass


class ModelRegistry:
    def __init__(self, store: ObjectStore) -> None:
        self.store = store

    # ── clés ──────────────────────────────────────────────────────────────
    @staticmethod
    def _tenant_prefix(tenant_id: str) -> str:
        return f"models/{validate_tenant_id(tenant_id)}/"

    def _version_prefix(self, tenant_id: str, version_id: str) -> str:
        return f"{self._tenant_prefix(tenant_id)}versions/{validate_version_id(version_id)}/"

    def _current_key(self, tenant_id: str) -> str:
        return f"{self._tenant_prefix(tenant_id)}CURRENT.json"

    # ── écriture ──────────────────────────────────────────────────────────
    def save_version(
        self,
        version: ModelVersion,
        model_state: dict[str, torch.Tensor],
        scores: dict[str, float],
        neighbors: dict[str, list[dict[str, Any]]] | None = None,
    ) -> ModelVersion:
        """Écrit une version complète. N'en fait PAS la version servie (cf. promote)."""
        import torch

        prefix = self._version_prefix(version.tenant_id, version.version_id)
        if self.store.get_bytes(prefix + "manifest.json") is not None:
            raise VersionAlreadyExistsError(
                f"{version.tenant_id}/{version.version_id} existe déjà -- une version est immuable"
            )
        buf = io.BytesIO()
        torch.save(model_state, buf)
        self.store.put_bytes(prefix + "model.pt", buf.getvalue())
        self.store.put_bytes(prefix + "scores.json", json.dumps(scores, sort_keys=True).encode())
        if neighbors is not None:
            self.store.put_bytes(
                prefix + "neighbors.json", json.dumps(neighbors, sort_keys=True).encode()
            )
        # EN DERNIER : marque la version comme complète
        self.store.put_bytes(prefix + "manifest.json", version.model_dump_json(indent=2).encode())
        return version

    def promote(self, tenant_id: str, version_id: str) -> ModelVersion:
        """Bascule atomique de la version servie (un seul PUT de CURRENT.json)."""
        version = self.get_version(tenant_id, version_id)
        pointer = {"version_id": version_id, "promoted_at": datetime.now(UTC).isoformat()}
        self.store.put_bytes(self._current_key(tenant_id), json.dumps(pointer).encode())
        return version

    # ── lecture ───────────────────────────────────────────────────────────
    def get_version(self, tenant_id: str, version_id: str) -> ModelVersion:
        raw = self.store.get_bytes(self._version_prefix(tenant_id, version_id) + "manifest.json")
        if raw is None:
            raise VersionNotFoundError(f"{tenant_id}/{version_id} : aucune version complète")
        return ModelVersion.model_validate_json(raw)

    def list_versions(self, tenant_id: str) -> list[ModelVersion]:
        """Versions COMPLÈTES uniquement (manifest présent), de la plus récente à la plus ancienne."""
        prefix = self._tenant_prefix(tenant_id) + "versions/"
        version_ids = sorted(
            {
                key[len(prefix) :].split("/", 1)[0]
                for key in self.store.list_keys(prefix)
                if key.endswith("/manifest.json")
            },
            reverse=True,
        )
        return [self.get_version(tenant_id, v) for v in version_ids if _VERSION_ID_RE.match(v)]

    def current_version_id(self, tenant_id: str) -> str | None:
        raw = self.store.get_bytes(self._current_key(tenant_id))
        if raw is None:
            return None
        return str(json.loads(raw)["version_id"])

    def current(self, tenant_id: str) -> ModelVersion | None:
        version_id = self.current_version_id(tenant_id)
        return None if version_id is None else self.get_version(tenant_id, version_id)

    def load_detection_artifacts(self, tenant_id: str) -> DetectionArtifacts | None:
        """Scores + voisins de la version SERVIE, lus en JSON (aucun import torch).
        None si le tenant n'a encore aucune version servie."""
        version_id = self.current_version_id(tenant_id)
        if version_id is None:
            return None
        version = self.get_version(tenant_id, version_id)
        prefix = self._version_prefix(tenant_id, version_id)
        scores_raw = self.store.get_bytes(prefix + "scores.json")
        if scores_raw is None:
            raise VersionNotFoundError(f"{tenant_id}/{version_id} : scores.json manquant")
        neighbors_raw = self.store.get_bytes(prefix + "neighbors.json")
        return DetectionArtifacts(
            version=version,
            scores=json.loads(scores_raw),
            neighbors=json.loads(neighbors_raw) if neighbors_raw is not None else {},
        )

    def load(self, tenant_id: str, version_id: str | None = None) -> LoadedModel:
        """Charge une version (défaut : la version servie) -- modèle reconstruit en eval()."""
        if version_id is None:
            version_id = self.current_version_id(tenant_id)
            if version_id is None:
                raise VersionNotFoundError(f"{tenant_id} : aucune version servie")
        import torch
        from pygod.nn.dominant import DOMINANTBase

        version = self.get_version(tenant_id, version_id)
        prefix = self._version_prefix(tenant_id, version_id)
        weights = self.store.get_bytes(prefix + "model.pt")
        scores_raw = self.store.get_bytes(prefix + "scores.json")
        if weights is None or scores_raw is None:
            raise VersionNotFoundError(f"{tenant_id}/{version_id} : artefacts manquants")
        state = torch.load(io.BytesIO(weights), map_location="cpu", weights_only=True)
        model = DOMINANTBase(
            in_dim=version.in_dim,
            hid_dim=version.hid_dim,
            num_layers=version.num_layers,
            dropout=version.dropout,
        )
        model.load_state_dict(state)
        model.eval()
        return LoadedModel(version=version, model=model, scores=json.loads(scores_raw))


class CurrentModelCache:
    """Côté lecteurs (API, P3.5/P3.6) : relit le pointeur CURRENT.json à chaque
    appel (un GET de quelques octets) et ne recharge les poids QUE si la version
    a changé. Une promotion est donc prise en compte à la requête suivante, sans
    redémarrage ni fenêtre où aucun modèle n'est servi."""

    def __init__(self, registry: ModelRegistry) -> None:
        self.registry = registry
        self._cache: dict[str, LoadedModel] = {}

    def get(self, tenant_id: str) -> LoadedModel | None:
        version_id = self.registry.current_version_id(tenant_id)
        if version_id is None:
            return None
        cached = self._cache.get(tenant_id)
        if cached is None or cached.version.version_id != version_id:
            cached = self.registry.load(tenant_id, version_id)
            self._cache[tenant_id] = cached
        return cached
