# packages/ml/features/embedder.py
"""P3.2 : encode une liste de « cartes texte » (text_card.py) en embeddings
sentence-transformers (all-MiniLM-L6-v2, 384-dim).

Modèle chargé en singleton paresseux (coûteux à charger, ~5s + téléchargement
HuggingFace au premier appel seulement, mis en cache localement ensuite) pour
éviter de le recharger à chaque appel de compute_node_features.py sur un grand
tenant.
"""

import numpy as np
from sentence_transformers import SentenceTransformer

EMBEDDING_DIM = 384
_MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"

_model: SentenceTransformer | None = None


def _get_model() -> SentenceTransformer:
    global _model
    if _model is None:
        _model = SentenceTransformer(_MODEL_NAME)
    return _model


def encode_texts(texts: list[str], *, batch_size: int = 32) -> np.ndarray:
    """Encode une liste de textes en matrice (len(texts), EMBEDDING_DIM).
    Liste vide -> matrice (0, EMBEDDING_DIM), jamais une erreur (un tenant sans
    nœud d'un type donné ne doit pas faire planter l'export).
    """
    if not texts:
        return np.zeros((0, EMBEDDING_DIM), dtype=np.float32)
    model = _get_model()
    embeddings = model.encode(
        texts, batch_size=batch_size, show_progress_bar=False, convert_to_numpy=True
    )
    return np.asarray(embeddings, dtype=np.float32)


def reset_model_cache() -> None:
    """Pour les tests : force un rechargement au prochain appel."""
    global _model
    _model = None
