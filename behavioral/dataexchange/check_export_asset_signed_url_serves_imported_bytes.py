"""export-asset-signed-url-serves-imported-bytes."""
from __future__ import annotations

import base64
import hashlib
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-asset-signed-url-serves-imported-bytes"
GROUP = "jobs"
SERVICES = ["dataexchange"]

_TERMINAL = {"COMPLETED", "ERROR", "TIMED_OUT", "CANCELLED"}


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _md5(body: bytes) -> str:
    return base64.b64encode(hashlib.md5(body).digest()).decode()


def _upload(ctx, url: str, body: bytes) -> None:
    """PUT the bytes to the upload URL an import job published."""
    req = urllib.request.Request(ctx.endpoint_url(url), data=body, method="PUT",
                                 headers={"Content-MD5": _md5(body)})
    with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
        assert resp.status == 200, f"upload to the import job's signed URL answered HTTP {resp.status}"


def _download(ctx, url: str) -> bytes:
    """GET the object behind the download URL an export job published."""
    with urllib.request.urlopen(ctx.endpoint_url(url), timeout=30,
                                context=_ssl_context(ctx.http_verify)) as resp:
        assert resp.status == 200, f"the export's signed URL answered HTTP {resp.status}"
        return resp.read()


def _run_job(ctx, dx, job_id: str) -> dict:
    """Start the job and poll GetJob until it reaches a terminal state."""
    dx.start_job(JobId=job_id)
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        job = dx.get_job(JobId=job_id)
        if job["State"] in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job stayed {job['State']!r} for {cap:.0f}s")
        time.sleep(2)


def _cancel_if_waiting(dx, job_id: str) -> None:
    if dx.get_job(JobId=job_id)["State"] == "WAITING":
        dx.cancel_job(JobId=job_id)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Bytes imported through a signed upload URL come back byte for byte from the download URL
    an EXPORT_ASSET_TO_SIGNED_URL job publishes, and the asset records their size.
    """
    dx = ctx.client("dataexchange")
    ds = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Description="sim2real signed url export",
        Name=ctx.unique_name("sim2real-dx-export-"),
        Tags={"sim2real": CHECK},
    )
    data_set_id = ds["Id"]
    ctx.on_cleanup(_teardown(lambda: dx.delete_data_set(DataSetId=data_set_id),
                             "ResourceNotFoundException"))
    rev = dx.create_revision(DataSetId=data_set_id, Comment="sim2real export revision",
                             Tags={"sim2real": CHECK})
    revision_id = rev["Id"]
    ctx.on_cleanup(_teardown(
        lambda: dx.delete_revision(DataSetId=data_set_id, RevisionId=revision_id),
        "ResourceNotFoundException",
    ))

    # Binary content with every byte value, so any re-encoding on either leg shows.
    body = bytes(range(256)) * 4 + b"\r\n\x00tail"
    imp = dx.create_job(
        Type="IMPORT_ASSET_FROM_SIGNED_URL",
        Details={"ImportAssetFromSignedUrl": {
            "AssetName": "payload.bin", "DataSetId": data_set_id,
            "Md5Hash": _md5(body), "RevisionId": revision_id,
        }},
    )
    import_id = imp["Id"]
    ctx.on_cleanup(_teardown(lambda: _cancel_if_waiting(dx, import_id), "ResourceNotFoundException"))
    _upload(ctx, imp["Details"]["ImportAssetFromSignedUrl"]["SignedUrl"], body)
    imported = _run_job(ctx, dx, import_id)
    assert imported["State"] == "COMPLETED", (
        f"the import ended {imported['State']!r}: {imported.get('Errors')!r}"
    )

    pages = dx.get_paginator("list_revision_assets").paginate(
        DataSetId=data_set_id, RevisionId=revision_id
    )
    assets = [a for page in pages for a in page["Assets"]]
    assert [a["Name"] for a in assets] == ["payload.bin"], (
        f"the revision lists assets {[a['Name'] for a in assets]!r}"
    )
    asset_id = assets[0]["Id"]
    asset = dx.get_asset(DataSetId=data_set_id, RevisionId=revision_id, AssetId=asset_id)
    size = asset["AssetDetails"]["S3SnapshotAsset"]["Size"]
    assert size == len(body), f"the asset records Size {size!r}, the upload was {len(body)} bytes"

    exp = dx.create_job(
        Type="EXPORT_ASSET_TO_SIGNED_URL",
        Details={"ExportAssetToSignedUrl": {
            "AssetId": asset_id, "DataSetId": data_set_id, "RevisionId": revision_id,
        }},
    )
    export_id = exp["Id"]
    ctx.on_cleanup(_teardown(lambda: _cancel_if_waiting(dx, export_id), "ResourceNotFoundException"))
    exported = _run_job(ctx, dx, export_id)
    assert exported["State"] == "COMPLETED", (
        f"the export ended {exported['State']!r}: {exported.get('Errors')!r}"
    )
    details = exported["Details"]["ExportAssetToSignedUrl"]
    named = (details["AssetId"] == asset_id, details["RevisionId"] == revision_id)
    assert named == (True, True), f"the export details name the asset and revision: {named!r}"

    served = _download(ctx, details["SignedUrl"])
    assert hashlib.sha256(served).hexdigest() == hashlib.sha256(body).hexdigest(), (
        f"the export served {len(served)} bytes that differ from the {len(body)} imported"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
