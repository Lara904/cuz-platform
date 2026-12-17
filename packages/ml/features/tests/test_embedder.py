import numpy as np

from packages.ml.features.embedder import EMBEDDING_DIM, encode_texts, reset_model_cache


def test_empty_list_returns_empty_matrix_of_correct_width() -> None:
    result = encode_texts([])
    assert result.shape == (0, EMBEDDING_DIM)


def test_encodes_to_expected_dimension() -> None:
    result = encode_texts(["Type: SERVER. Nom: web-01."])
    assert result.shape == (1, EMBEDDING_DIM)
    assert result.dtype == np.float32


def test_never_produces_nan() -> None:
    result = encode_texts(["Type: SERVER. Nom: web-01.", "Type: USER. Nom: alice."])
    assert not np.isnan(result).any()


def test_deterministic_same_text_same_embedding() -> None:
    text = "Type: DATABASE. Nom: billing-core. is_admin: true."
    a = encode_texts([text])
    b = encode_texts([text])
    np.testing.assert_array_equal(a, b)


def test_different_texts_produce_different_embeddings() -> None:
    a = encode_texts(["Type: SERVER. Nom: web-01."])
    b = encode_texts(["Type: USER. Nom: alice."])
    assert not np.array_equal(a, b)


def test_batch_matches_individual_encoding() -> None:
    """Encoder en lot doit donner le même résultat qu'encoder un par un --
    sinon le batch_size changerait silencieusement les features."""
    texts = ["Type: SERVER. Nom: a.", "Type: USER. Nom: b.", "Type: DATABASE. Nom: c."]
    batch = encode_texts(texts, batch_size=32)
    individual = np.stack([encode_texts([t])[0] for t in texts])
    np.testing.assert_allclose(batch, individual, atol=1e-5)


def test_reset_model_cache_does_not_break_subsequent_calls() -> None:
    reset_model_cache()
    result = encode_texts(["Type: SERVER. Nom: web-01."])
    assert result.shape == (1, EMBEDDING_DIM)
