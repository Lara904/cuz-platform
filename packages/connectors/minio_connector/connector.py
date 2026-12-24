# packages/connectors/minio/connector.py
import asyncio
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from minio import Minio, MinioAdmin
from minio.credentials.providers import StaticProvider

from packages.connectors.minio_connector.iam import parse_policy_document, split_policy_names
from packages.connectors.minio_connector.mapper import MinIOMapper
from packages.core.interfaces.connector import IConnector
from packages.core.models.events import EventType, RawEvent


class MinIOIAMScanError(RuntimeError):
    """Lecture IAM impossible : le scan MinIO échoue explicitement (jamais un inventaire
    IAM vide présenté comme complet -- la réconciliation de présence, DEC-048, en
    déduirait que tous les comptes ont disparu)."""


class MinIOConnector(IConnector):
    """Buckets (P1.2) + accès IAM (DEC-049) : utilisateurs MinIO, policies attachées
    directement ou via un groupe, et les buckets que ces policies ouvrent.

    `scan_iam=False` (MINIO_SCAN_IAM=false) : buckets seuls, pour un compte de lecture
    sans droits d'administration -- choix de déploiement explicite."""

    def __init__(
        self,
        tenant_id: str,
        endpoint: str,
        access_key: str,
        secret_key: str,
        secure: bool = False,
        scan_iam: bool = True,
        admin_client: Any = None,
    ):
        self.tenant_id = tenant_id
        self.client = Minio(endpoint, access_key=access_key, secret_key=secret_key, secure=secure)
        self.mapper = MinIOMapper(tenant_id)
        self.endpoint = endpoint
        self.scan_iam = scan_iam
        self.admin: Any = admin_client or (
            MinioAdmin(
                endpoint=endpoint,
                credentials=StaticProvider(access_key, secret_key),
                secure=secure,
            )
            if scan_iam
            else None
        )

    async def test_connection(self) -> bool:
        try:
            list(self.client.list_buckets())
            return True
        except Exception:
            return False

    def _is_bucket_public(self, bucket_name: str) -> bool:
        try:
            policy = json.loads(self.client.get_bucket_policy(bucket_name))
            for statement in policy.get("Statement", []):
                if statement.get("Effect") != "Allow":
                    continue
                principal = statement.get("Principal", {})
                # Supporte "*" et {"AWS": ["*"]} et {"AWS": "*"}
                if principal == "*":
                    return True
                aws = principal.get("AWS", [])
                if "*" in (aws if isinstance(aws, list) else [aws]):
                    return True
            return False
        except Exception:
            return False

    def _get_bucket_tags(self, bucket_name: str) -> dict[str, Any]:
        try:
            tags = self.client.get_bucket_tags(bucket_name)
            return dict(tags) if tags else {}
        except Exception:
            return {}

    def _list_objects_with_tags(self, bucket_name: str) -> list[dict[str, Any]]:
        objects = []
        try:
            for obj in self.client.list_objects(bucket_name, recursive=True):
                obj_tags = {}
                try:
                    t = self.client.get_object_tags(bucket_name, obj.object_name)
                    obj_tags = dict(t) if t else {}
                except Exception:
                    pass
                objects.append(
                    {
                        "name": obj.object_name,
                        "size": obj.size,
                        "last_modified": obj.last_modified.isoformat()
                        if obj.last_modified
                        else None,
                        "tags": obj_tags,
                    }
                )
        except Exception:
            pass
        return objects

    async def pull_full(self) -> list[RawEvent]:
        events = []
        buckets = self.client.list_buckets()
        for bucket in buckets:
            is_public = self._is_bucket_public(bucket.name)
            bucket_tags = self._get_bucket_tags(bucket.name)
            objects = self._list_objects_with_tags(bucket.name)
            raw = {
                "bucket_name": bucket.name,
                "creation_date": bucket.creation_date.isoformat() if bucket.creation_date else None,
                "is_public": is_public,
                "tags": bucket_tags,
                "objects": objects,
                "endpoint": self.endpoint,
            }
            events.append(
                RawEvent(
                    event_id=str(uuid.uuid4()),
                    tenant_id=self.tenant_id,
                    source="minio",
                    event_type=EventType.NODE_CREATED,
                    timestamp=datetime.now(UTC),
                    raw_data=raw,
                )
            )
        if self.scan_iam:
            # Après les buckets : les arêtes ALLOWS visent des buckets déjà publiés (un
            # bucket absent au moment de l'écriture est rattrapé au scan suivant).
            events.extend(self._iam_events([b.name for b in buckets]))
        return events

    def _iam_events(self, known_buckets: list[str]) -> list[RawEvent]:
        admin = self.admin
        if admin is None:
            raise MinIOIAMScanError("lecture IAM demandée sans client d'administration")
        try:
            users: dict[str, Any] = json.loads(admin.user_list() or "{}")
            group_names: list[str] = json.loads(admin.group_list() or "[]") or []
            group_policies: dict[str, list[str]] = {}
            for group in group_names:
                info = json.loads(admin.group_info(group))
                if info.get("status", "enabled") == "enabled":
                    group_policies[group] = split_policy_names(info.get("policy"))
            documents: dict[str, dict[str, Any]] = {}

            def document(name: str) -> dict[str, Any]:
                if name not in documents:
                    documents[name] = parse_policy_document(admin.policy_info(name))
                return documents[name]

            events = []
            for access_key, info in sorted(users.items()):
                granted: list[tuple[str, str]] = [
                    (name, "direct") for name in split_policy_names(info.get("policyName"))
                ]
                for group in info.get("memberOf") or []:
                    granted += [(name, f"group:{group}") for name in group_policies.get(group, [])]
                raw = {
                    "object_type": "iam_user",
                    "access_key": access_key,
                    "status": info.get("status", "enabled"),
                    "member_of": list(info.get("memberOf") or []),
                    "policies": [
                        {"name": name, "granted_via": via, "document": document(name)}
                        for name, via in granted
                    ],
                    "known_buckets": known_buckets,
                    "endpoint": self.endpoint,
                }
                events.append(
                    RawEvent(
                        event_id=str(uuid.uuid4()),
                        tenant_id=self.tenant_id,
                        source="minio",
                        event_type=EventType.NODE_CREATED,
                        timestamp=datetime.now(UTC),
                        raw_data=raw,
                    )
                )
            return events
        except Exception as e:
            raise MinIOIAMScanError(
                f"lecture IAM MinIO impossible ({type(e).__name__}: {e}) -- droits "
                "d'administration requis, ou MINIO_SCAN_IAM=false pour ne lire que les buckets"
            ) from e

    async def subscribe_events(self) -> AsyncIterator[RawEvent]:
        while True:
            events = await self.pull_full()
            for e in events:
                yield e
            await asyncio.sleep(3600)
