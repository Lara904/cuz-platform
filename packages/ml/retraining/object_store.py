"""P3.4 : stockage objet des modèles GNN versionnés.

Deux implémentations d'une même interface minimale (put/get/list) :

- `S3ObjectStore` : stockage objet compatible S3 via le client `minio` déjà
  dépendance du dépôt (P1). Cible locale : le conteneur `cuz-model-store`
  (infra/docker/docker-compose.yml, ports 9002/9003), cible prod : n'importe
  quel S3 (AWS S3, Scaleway, OVH...) sans changer de code.
- `LocalObjectStore` : répertoire disque, pour les tests et un usage hors
  Docker. Même sémantique, jamais utilisé par défaut en dehors de
  CUZ_MODEL_STORE=local.

POURQUOI PAS `acme-minio` (le MinIO déjà démarré) : c'est le MinIO
d'AcmeCorp, le SI SCANNÉ. Le connecteur MinIO
(packages/connectors/minio_connector/connector.py::pull_full) liste TOUS les
buckets : un bucket de modèles CUz posé là serait ingéré comme un actif
d'AcmeCorp dans le graphe, puis servirait à entraîner le modèle suivant --
pollution du graphe par l'outil qui l'analyse. Le stockage des modèles est une
ressource de la plateforme CUz, pas du client : instance dédiée `cuz-model-store`.

Atomicité : un PUT d'objet S3/MinIO est atomique (un lecteur voit l'ancien ou
le nouvel objet, jamais un objet partiel). `LocalObjectStore` reproduit cette
garantie par écriture dans un fichier temporaire puis `os.replace` (atomique
sur un même système de fichiers POSIX). C'est la base de la bascule de version
sans interruption (cf. model_registry.py).
"""

from __future__ import annotations

import io
import os
import tempfile
from pathlib import Path
from typing import Any, Protocol

DEFAULT_BUCKET = "cuz-models"


class ObjectStore(Protocol):
    def put_bytes(self, key: str, data: bytes) -> None: ...

    def get_bytes(self, key: str) -> bytes | None:
        """None si l'objet n'existe pas -- jamais une exception pour ce cas attendu."""
        ...

    def list_keys(self, prefix: str) -> list[str]: ...

    def delete_key(self, key: str) -> None:
        """P2.18 (DEC-053) : rétention des snapshots. Absent -> aucune erreur."""
        ...


class LocalObjectStore:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        path = (self.root / key).resolve()
        if self.root.resolve() not in path.parents:
            raise ValueError(f"LocalObjectStore: clé hors du répertoire racine refusée : {key!r}")
        return path

    def put_bytes(self, key: str, data: bytes) -> None:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def get_bytes(self, key: str) -> bytes | None:
        path = self._path(key)
        if not path.is_file():
            return None
        return path.read_bytes()

    def list_keys(self, prefix: str) -> list[str]:
        base = self.root.resolve()
        keys = []
        for path in base.rglob("*"):
            if path.is_file() and not path.name.startswith(".tmp-"):
                key = path.relative_to(base).as_posix()
                if key.startswith(prefix):
                    keys.append(key)
        return sorted(keys)

    def delete_key(self, key: str) -> None:
        path = self._path(key)
        if path.is_file():
            path.unlink()


class S3ObjectStore:
    """`client` : instance `minio.Minio` (injectable pour les tests)."""

    def __init__(self, client: Any, bucket: str = DEFAULT_BUCKET) -> None:
        self.client = client
        self.bucket = bucket
        if not self.client.bucket_exists(bucket):
            self.client.make_bucket(bucket)

    def put_bytes(self, key: str, data: bytes) -> None:
        self.client.put_object(self.bucket, key, io.BytesIO(data), length=len(data))

    def get_bytes(self, key: str) -> bytes | None:
        from minio.error import S3Error

        try:
            response = self.client.get_object(self.bucket, key)
        except S3Error as e:
            if e.code in ("NoSuchKey", "NoSuchObject"):
                return None
            raise
        try:
            return bytes(response.read())
        finally:
            response.close()
            response.release_conn()

    def list_keys(self, prefix: str) -> list[str]:
        objects = self.client.list_objects(self.bucket, prefix=prefix, recursive=True)
        return sorted(str(o.object_name) for o in objects)

    def delete_key(self, key: str) -> None:
        self.client.remove_object(self.bucket, key)


def object_store_from_env(bucket: str | None = None, local_dir: str | None = None) -> ObjectStore:
    """Construit le stockage depuis l'environnement (.env) :

    CUZ_MODEL_STORE            s3 (défaut) | local
    CUZ_MODEL_STORE_DIR        racine disque si local (défaut ./data/models, ignoré par git)
    CUZ_MODEL_STORE_ENDPOINT   host:port S3 (défaut localhost:9002 = cuz-model-store)
    CUZ_MODEL_STORE_ACCESS_KEY / CUZ_MODEL_STORE_SECRET_KEY   OBLIGATOIRES si s3
    CUZ_MODEL_STORE_BUCKET     défaut cuz-models
    CUZ_MODEL_STORE_SECURE     true|false (défaut false : HTTP local)

    `bucket` / `local_dir` : autre usage du même stockage plateforme (P2.18 : snapshots du
    graphe dans le bucket `cuz-snapshots`), mêmes identifiants.

    Pas d'identifiant par défaut codé en dur : une variable manquante lève une
    erreur explicite plutôt qu'une connexion silencieuse avec un secret de démo.
    """
    from dotenv import load_dotenv

    load_dotenv()
    kind = os.getenv("CUZ_MODEL_STORE", "s3").lower()
    if kind == "local":
        return LocalObjectStore(local_dir or os.getenv("CUZ_MODEL_STORE_DIR") or "data/models")
    if kind != "s3":
        raise ValueError(f"CUZ_MODEL_STORE={kind!r} inconnu (attendu : s3 ou local)")

    access_key = os.getenv("CUZ_MODEL_STORE_ACCESS_KEY")
    secret_key = os.getenv("CUZ_MODEL_STORE_SECRET_KEY")
    if not access_key or not secret_key:
        raise RuntimeError(
            "CUZ_MODEL_STORE_ACCESS_KEY / CUZ_MODEL_STORE_SECRET_KEY absents de "
            "l'environnement -- requis pour le stockage S3 des modèles (cuz-model-store)."
        )
    from minio import Minio

    client = Minio(
        os.getenv("CUZ_MODEL_STORE_ENDPOINT", "localhost:9002"),
        access_key=access_key,
        secret_key=secret_key,
        secure=os.getenv("CUZ_MODEL_STORE_SECURE", "false").lower() == "true",
    )
    return S3ObjectStore(client, bucket or os.getenv("CUZ_MODEL_STORE_BUCKET") or DEFAULT_BUCKET)
