# packages/core/secret_detection.py
"""Détection de secrets en clair par NOM de clé (CIS-010).

Partagé par les connecteurs Terraform (attributs du tfstate) et Kubernetes
(variables d'environnement littérales des conteneurs). Règle de sûreté : on ne
renvoie JAMAIS la valeur d'un secret, seulement le nom de la clé -- la valeur ne
quitte pas le connecteur et n'atteint jamais le graphe.

Heuristique documentée (pas de deviner sur la valeur elle-même) : une clé est
considérée comme portant un secret si son nom contient un des marqueurs de
SECRET_KEY_MARKERS, et qu'elle n'est pas une simple RÉFÉRENCE vers un secret
stocké ailleurs (suffixes de NON_SECRET_SUFFIXES : un ARN, un id, un nom de
secret Vault/Key Vault sont des pointeurs, pas des secrets)."""

import re

SECRET_KEY_MARKERS = (
    "password",
    "passwd",
    "secret",
    "token",
    "private_key",
    "privatekey",
    "access_key",
    "accesskey",
    "api_key",
    "apikey",
    "credential",
)

NON_SECRET_SUFFIXES = (
    "_arn",
    "_id",
    "_ids",
    "_name",
    "_ref",
    "_version",
    "_policy",
    "_path",
    "_file",
    "_enabled",
    "_length",
)

_NORMALIZE = re.compile(r"[^a-z0-9]+")


def _normalize(key: str) -> str:
    """`DB_PASSWORD`, `db-password`, `dbPassword` -> `db_password` (camelCase inclus)."""
    snake = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", key)
    return _NORMALIZE.sub("_", snake.lower()).strip("_")


def is_secret_key(key: str) -> bool:
    normalized = _normalize(key)
    if normalized.endswith(NON_SECRET_SUFFIXES):
        return False
    compact = normalized.replace("_", "")
    return any(marker.replace("_", "") in compact for marker in SECRET_KEY_MARKERS)


def plaintext_secret_keys(values: dict[str, object]) -> list[str]:
    """Noms (triés) des clés dont le nom évoque un secret ET dont la valeur est
    une chaîne littérale non vide. Un booléen/None/nombre n'est pas un secret
    (ex: `manage_master_user_password = true`)."""
    return sorted(
        key
        for key, value in values.items()
        if isinstance(value, str) and value.strip() and is_secret_key(key)
    )
