"""Write a FICTIONAL organisation's security exports as file drops - to a folder or to object storage.

Used to prove a cloud deployment end to end without any real data: the exports land where real products would
drop theirs (s3://, az://, gs:// or a folder), LODESTAR's live mode picks them up through the file_drop adapter,
and the assets CSV gives the run its CMDB.

    lodestar seed-drops --drops s3://lodestar/drops --assets data/seed/assets.csv --create-bucket
    lodestar seed-drops --drops data/drop --vertical power_utilities

Every name, host, user and domain is invented (see lodestar/demo/generator.py). Pair with
deploy/compose/lodestar.cloud-sim.yaml, which maps one file_drop connector per domain.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from ..objstore import is_url, open_location
from ..verticals import load_vertical
from .generator import Gen

FIELDS = ("finding_id", "finding_type", "title", "description", "severity", "status", "asset_id", "user_id", "app_id",
          "cve", "first_seen", "last_seen", "remediation")
ASSET_COLS = ("asset_id", "name", "asset_type", "business_service", "owner", "criticality", "exposure",
              "data_classification", "tags", "aliases", "ips", "macs", "external_ids")


def create_bucket(url: str) -> None:
    """Emulators start empty: make the bucket / container if it is missing (never needed on a real cloud,
    where the deployment template creates it)."""
    u = urlparse(url)
    if u.scheme == "s3":
        import boto3
        s3 = boto3.client("s3", endpoint_url=os.environ.get("LODESTAR_S3_ENDPOINT_URL") or None)
        if u.netloc not in {b["Name"] for b in s3.list_buckets().get("Buckets", [])}:
            s3.create_bucket(Bucket=u.netloc)
    elif u.scheme == "az":
        from azure.core.exceptions import ResourceExistsError
        from azure.storage.blob import BlobServiceClient
        svc = BlobServiceClient.from_connection_string(os.environ["AZURE_STORAGE_CONNECTION_STRING"])
        try:
            svc.create_container(u.path.strip("/").split("/")[0])
        except ResourceExistsError:
            pass
    elif u.scheme == "gs":
        from google.api_core.exceptions import Conflict
        from google.auth.credentials import AnonymousCredentials
        from google.cloud import storage
        try:
            storage.Client(credentials=AnonymousCredentials(), project="local").create_bucket(u.netloc)
        except Conflict:
            pass


def add_arguments(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--vertical", default="banking")
    ap.add_argument("--drops", required=True, help="folder or s3:// az:// gs:// location; one sub-folder per domain")
    ap.add_argument("--assets", help="write the CMDB export (assets CSV) here")
    ap.add_argument("--create-bucket", action="store_true", help="create the bucket / container first (emulators)")
    ap.add_argument("--age-minutes", type=int, default=5,
                    help="name exports this many minutes in the past (files must be settled before they are read)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="lodestar seed-drops", description=__doc__.split("\n\n")[0])
    add_arguments(ap)
    return run(ap.parse_args(argv))


def run(args: argparse.Namespace) -> int:
    as_of = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    ds = Gen(args.vertical, as_of).build(load_vertical(args.vertical).crown_jewel_services)
    if args.create_bucket and is_url(args.drops):
        create_bucket(args.drops)
    stamp = (as_of - timedelta(minutes=args.age_minutes)).strftime("%Y%m%dT%H%M")
    total = 0
    for domain, body in sorted(ds["domains"].items()):
        rows = [{k: f.get(k) for k in FIELDS if f.get(k) not in (None, "")} for f in body["findings"]]
        store = open_location(f"{args.drops.rstrip('/')}/{domain}")
        where = store.write(f"export-{stamp}.json", json.dumps({"items": rows}, default=str).encode(), "application/json")
        total += len(rows)
        print(f"  {domain:13s} {len(rows):5d} findings -> {where}")
    if args.assets:
        p = Path(args.assets)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=ASSET_COLS, extrasaction="ignore")
            w.writeheader()
            for a in ds["assets"]:
                w.writerow({**a, "tags": ";".join(a.get("tags") or []), "owner": a.get("owner") or ""})
        print(f"  assets        {len(ds['assets']):5d} rows     -> {p}")
    print(f"{ds['org_name']}: {total} synthetic findings in {len(ds['domains'])} domains (FICTIONAL data)")
    return 0
