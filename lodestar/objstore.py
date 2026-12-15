"""Object storage, one interface for every cloud: a local folder, Amazon S3 (and S3-compatible stores such as
MinIO, Ceph, Wasabi, OCI or Cloudflare R2), Azure Blob Storage and Google Cloud Storage.

LODESTAR uses it in two places, so containers never need a shared disk:

* file drops   connectors.<domain>.settings.path  - a folder, or a URL such as s3://sec-exports/firewall
* reports      reporting.publish_url              - every scheduled report is also written there

Locations
  data/drop/edr  or  file:///srv/drop/edr      local folder (relative paths are relative to the repository root)
  s3://bucket/prefix                            AWS default credential chain (task role, IRSA, instance profile, env);
                                                env LODESTAR_S3_ENDPOINT_URL for S3-compatible stores
  az://account/container/prefix                 DefaultAzureCredential (managed identity, workload identity, CLI);
                                                env AZURE_STORAGE_CONNECTION_STRING instead, for Azurite / keys
  gs://bucket/prefix                            Google application default credentials (Cloud Run / GKE workload
                                                identity); env STORAGE_EMULATOR_HOST for an emulator

Only the client library of the scheme in use is imported (extras: aws, azure, gcp; all three in `cloud`).
Credentials never live in YAML.
"""
from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

SCHEMES = ("file", "s3", "az", "gs")


class ObjectStoreError(RuntimeError):
    pass


@dataclass(frozen=True)
class Obj:
    key: str                  # full key inside the store (folder-relative for local)
    name: str                 # last path segment
    modified: datetime        # UTC
    size: int


def is_url(location: str | Path | None) -> bool:
    return isinstance(location, str) and urlparse(location).scheme in SCHEMES[1:]


def _match(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(name, p) for p in patterns)


class ObjectStore:
    """list / read / write under one prefix."""
    url: str

    def list(self, patterns: Iterable[str] = ("*",), recursive: bool = False) -> list[Obj]:
        """Objects directly under the prefix whose name matches a pattern. recursive=True also lists sub-folders
        (y=/m=/d=/h= export layouts); the pattern then applies to the last path segment."""
        raise NotImplementedError

    def read(self, key: str) -> bytes:
        raise NotImplementedError

    def write(self, name: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        raise NotImplementedError

    def exists(self) -> bool:
        """The location can be listed (folder exists / bucket reachable with these credentials)."""
        try:
            self.list(("*",))
            return True
        except Exception:
            return False

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.url})"


# ------------------------------------------------------------------------------------------------ local
class LocalStore(ObjectStore):
    def __init__(self, folder: Path):
        self.folder = Path(folder)
        self.url = str(self.folder)

    def exists(self) -> bool:
        return self.folder.is_dir()

    def list(self, patterns: Iterable[str] = ("*",), recursive: bool = False) -> list[Obj]:
        if not self.folder.is_dir():
            raise FileNotFoundError(f"folder not found: {self.folder}")
        pats = list(patterns)
        out = []
        for p in (self.folder.rglob("*") if recursive else self.folder.iterdir()):
            if p.is_file() and _match(p.name, pats):
                st = p.stat()
                rel = p.relative_to(self.folder).as_posix()
                out.append(Obj(key=rel, name=rel, modified=datetime.fromtimestamp(st.st_mtime, tz=timezone.utc),
                               size=st.st_size))
        return out

    def read(self, key: str) -> bytes:
        return (self.folder / key).read_bytes()

    def write(self, name: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        dest = self.folder / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".part")
        tmp.write_bytes(data)
        tmp.replace(dest)                     # atomic: a reader never sees half a report
        return str(dest)


def _prefix(path: str) -> str:
    p = path.strip("/")
    return p + "/" if p else ""


# ------------------------------------------------------------------------------------------------ S3
class S3Store(ObjectStore):
    def __init__(self, bucket: str, prefix: str):
        try:
            import boto3
            from botocore.config import Config
        except ImportError as exc:
            raise ObjectStoreError("s3:// locations need boto3: pip install 'lodestar-security[aws]'") from exc
        self.bucket, self.prefix = bucket, _prefix(prefix)
        self.url = f"s3://{bucket}/{self.prefix}"
        endpoint = os.environ.get("LODESTAR_S3_ENDPOINT_URL") or None
        self.client = boto3.client("s3", endpoint_url=endpoint,
                                   config=Config(retries={"max_attempts": 5, "mode": "standard"},
                                                 s3={"addressing_style": "path" if endpoint else "auto"}))

    def list(self, patterns: Iterable[str] = ("*",), recursive: bool = False) -> list[Obj]:
        pats, out = list(patterns), []
        for page in self.client.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=self.prefix):
            for o in page.get("Contents") or []:
                rel = o["Key"][len(self.prefix):]
                if not rel or (not recursive and "/" in rel) or not _match(rel.rsplit("/", 1)[-1], pats):
                    continue
                out.append(Obj(key=o["Key"], name=rel, modified=o["LastModified"].astimezone(timezone.utc), size=o["Size"]))
        return out

    def read(self, key: str) -> bytes:
        return self.client.get_object(Bucket=self.bucket, Key=key)["Body"].read()

    def write(self, name: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        key = self.prefix + name
        self.client.put_object(Bucket=self.bucket, Key=key, Body=data, ContentType=content_type)
        return f"s3://{self.bucket}/{key}"


# ------------------------------------------------------------------------------------------------ Azure Blob
class AzureBlobStore(ObjectStore):
    def __init__(self, account: str, container: str, prefix: str):
        try:
            from azure.storage.blob import ContainerClient
        except ImportError as exc:
            raise ObjectStoreError("az:// locations need azure-storage-blob: pip install 'lodestar-security[azure]'") from exc
        self.prefix = _prefix(prefix)
        self.url = f"az://{account}/{container}/{self.prefix}"
        conn = os.environ.get("AZURE_STORAGE_CONNECTION_STRING")
        if conn:
            self.client = ContainerClient.from_connection_string(conn, container_name=container)
        else:
            from azure.identity import DefaultAzureCredential
            self.client = ContainerClient(f"https://{account}.blob.core.windows.net", container_name=container,
                                          credential=DefaultAzureCredential())

    def list(self, patterns: Iterable[str] = ("*",), recursive: bool = False) -> list[Obj]:
        pats, out = list(patterns), []
        for b in self.client.list_blobs(name_starts_with=self.prefix or None):
            rel = b.name[len(self.prefix):]
            if not rel or (not recursive and "/" in rel) or not _match(rel.rsplit("/", 1)[-1], pats):
                continue
            out.append(Obj(key=b.name, name=rel, modified=b.last_modified.astimezone(timezone.utc), size=b.size))
        return out

    def read(self, key: str) -> bytes:
        return self.client.download_blob(key).readall()

    def write(self, name: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        from azure.storage.blob import ContentSettings
        key = self.prefix + name
        self.client.upload_blob(key, data, overwrite=True, content_settings=ContentSettings(content_type=content_type))
        return f"{self.url}{name}"


# ------------------------------------------------------------------------------------------------ Google Cloud Storage
class GCSStore(ObjectStore):
    def __init__(self, bucket: str, prefix: str):
        try:
            from google.cloud import storage
        except ImportError as exc:
            raise ObjectStoreError("gs:// locations need google-cloud-storage: pip install 'lodestar-security[gcp]'") from exc
        self.prefix = _prefix(prefix)
        self.url = f"gs://{bucket}/{self.prefix}"
        if os.environ.get("STORAGE_EMULATOR_HOST"):
            from google.auth.credentials import AnonymousCredentials
            client = storage.Client(credentials=AnonymousCredentials(), project=os.environ.get("GOOGLE_CLOUD_PROJECT", "local"))
        else:
            client = storage.Client(project=os.environ.get("GOOGLE_CLOUD_PROJECT") or None)
        self.bucket = client.bucket(bucket)
        self._client = client

    def list(self, patterns: Iterable[str] = ("*",), recursive: bool = False) -> list[Obj]:
        pats, out = list(patterns), []
        for b in self._client.list_blobs(self.bucket, prefix=self.prefix or None):
            rel = b.name[len(self.prefix):]
            if not rel or (not recursive and "/" in rel) or not _match(rel.rsplit("/", 1)[-1], pats):
                continue
            out.append(Obj(key=b.name, name=rel, modified=b.updated.astimezone(timezone.utc), size=int(b.size or 0)))
        return out

    def read(self, key: str) -> bytes:
        return self.bucket.blob(key).download_as_bytes()

    def write(self, name: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        key = self.prefix + name
        self.bucket.blob(key).upload_from_string(data, content_type=content_type)
        return f"gs://{self.bucket.name}/{key}"


def open_location(location: str | Path, base: Path | None = None) -> ObjectStore:
    """A folder path or a file:// / s3:// / az:// / gs:// URL -> ObjectStore."""
    loc = str(location)
    u = urlparse(loc)
    if u.scheme == "s3":
        if not u.netloc:
            raise ObjectStoreError(f"{loc}: expected s3://<bucket>/<prefix>")
        return S3Store(u.netloc, u.path)
    if u.scheme == "az":
        parts = u.path.strip("/").split("/", 1)
        if not u.netloc or not parts[0]:
            raise ObjectStoreError(f"{loc}: expected az://<storage-account>/<container>/<prefix>")
        return AzureBlobStore(u.netloc, parts[0], parts[1] if len(parts) > 1 else "")
    if u.scheme == "gs":
        if not u.netloc:
            raise ObjectStoreError(f"{loc}: expected gs://<bucket>/<prefix>")
        return GCSStore(u.netloc, u.path)
    if u.scheme == "file":
        return LocalStore(Path(u.path))
    if u.scheme and len(u.scheme) > 1:          # "C:\drop" parses with scheme "c" on Windows
        raise ObjectStoreError(f"{loc}: unsupported scheme '{u.scheme}' (use a folder, file://, s3://, az:// or gs://)")
    p = Path(loc)
    return LocalStore(p if p.is_absolute() or base is None else base / p)


CONTENT_TYPES = {".html": "text/html; charset=utf-8", ".md": "text/markdown; charset=utf-8",
                 ".json": "application/json", ".csv": "text/csv"}
