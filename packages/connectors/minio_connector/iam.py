# packages/connectors/minio_connector/iam.py
"""DEC-049 : lecture des accès IAM MinIO (utilisateurs, policies) -> qui peut lire
ou écrire quel bucket.

Fonctions pures (aucun appel réseau) : le connecteur leur passe les réponses brutes
de l'API d'administration MinIO (madmin v3), le mapper produit les nœuds/arêtes.

Ce qui est évalué, honnêtement :
- une policy est un document IAM au format AWS (Statement / Effect / Action / Resource) ;
- un bucket est accessible s'il est couvert par un `Allow` portant au moins une action
  `s3:*` (motifs `*` et `?` des ARN gérés, contre la liste réelle des buckets) ;
- un `Deny` retire les actions qu'il couvre (`*` / `s3:*` retire tout le bucket) ;
- une instruction avec `Condition` est retenue, marquée `conditional` : les conditions
  (IP source, date...) dépendent de la requête et ne sont pas évaluables statiquement.
Non couvert (documenté dans docs/known-limits.md) : comptes de service (clés d'accès
rattachées à un utilisateur, qui héritent de ses policies ou d'une policy en ligne),
policies de bucket nominatives (seule la policy anonyme est lue, `is_public`).
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from typing import Any

S3_ARN_PREFIX = "arn:aws:s3:::"
_WRITE_HINTS = ("put", "delete", "create", "replicate", "restore", "abort")


@dataclass
class BucketAccess:
    actions: set[str] = field(default_factory=set)
    conditional: bool = False

    @property
    def level(self) -> str:
        lowered = [a.lower() for a in self.actions]
        if any(a in ("*", "s3:*") or any(h in a for h in _WRITE_HINTS) for a in lowered):
            return "write"
        return "read"


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    return [str(v) for v in (value if isinstance(value, list) else [value])]


def parse_policy_document(raw: str | dict[str, Any]) -> dict[str, Any]:
    """Accepte le document IAM brut ou l'enveloppe `{"PolicyName", "Policy"}` (madmin v2)."""
    doc = json.loads(raw) if isinstance(raw, str) else raw
    if isinstance(doc, dict) and "Policy" in doc and "Statement" not in doc:
        inner = doc["Policy"]
        doc = json.loads(inner) if isinstance(inner, str) else inner
    if not isinstance(doc, dict):
        raise ValueError("policy MinIO illisible : document JSON attendu")
    return doc


def _s3_actions(statement: dict[str, Any]) -> list[str]:
    return [a for a in _as_list(statement.get("Action")) if a == "*" or a.lower().startswith("s3:")]


def _matched_buckets(statement: dict[str, Any], known_buckets: list[str]) -> set[str]:
    matched: set[str] = set()
    for resource in _as_list(statement.get("Resource")):
        if resource == "*":
            matched.update(known_buckets)
            continue
        if not resource.startswith(S3_ARN_PREFIX):
            continue
        bucket_pattern = resource[len(S3_ARN_PREFIX) :].split("/", 1)[0]
        matched.update(b for b in known_buckets if fnmatch.fnmatchcase(b, bucket_pattern))
    return matched


def bucket_access(policy: dict[str, Any], known_buckets: list[str]) -> dict[str, BucketAccess]:
    """bucket -> actions autorisées par la policy (après application des Deny)."""
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    access: dict[str, BucketAccess] = {}
    for st in statements:
        if st.get("Effect") != "Allow":
            continue
        actions = _s3_actions(st)
        if not actions:
            continue
        for bucket in _matched_buckets(st, known_buckets):
            entry = access.setdefault(bucket, BucketAccess())
            entry.actions.update(actions)
            entry.conditional = entry.conditional or bool(st.get("Condition"))
    for st in statements:
        if st.get("Effect") != "Deny" or st.get("Condition"):
            continue  # un Deny conditionnel ne retire rien de façon certaine
        denied = _s3_actions(st)
        for bucket in _matched_buckets(st, known_buckets):
            if bucket not in access:
                continue
            if any(a in ("*", "s3:*") for a in denied):
                del access[bucket]
            else:
                access[bucket].actions -= set(denied)
                if not access[bucket].actions:
                    del access[bucket]
    return access


def is_admin_policy(policy: dict[str, Any]) -> bool:
    """Allow `*` / `s3:*` / `admin:*` sur toutes les ressources."""
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if st.get("Effect") != "Allow":
            continue
        actions = {a.lower() for a in _as_list(st.get("Action"))}
        resources = set(_as_list(st.get("Resource")))
        if actions & {"*", "s3:*", "admin:*"} and resources & {"*", f"{S3_ARN_PREFIX}*"}:
            return True
        if "admin:*" in actions:
            return True
    return False


def split_policy_names(value: Any) -> list[str]:
    """`policyName` MinIO = chaîne séparée par des virgules (ou liste)."""
    names = value.split(",") if isinstance(value, str) else _as_list(value)
    return [n.strip() for n in names if n and n.strip()]
