"""presigned-upload-of-other-zip-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import ssl
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'presigned-upload-of-other-zip-rejected'
GROUP = 'source-uploads'
SERVICES = ['amplifygen3']

_SIZE_WAIT_S = 120
_FROZEN_READS = 5


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _archive(body: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(zipfile.ZipInfo("index.html", (2024, 1, 1, 0, 0, 0)), body)
    return buf.getvalue()


def _b64_sha256(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _put(ctx, url: str, data: bytes, checksum: str) -> tuple[int, bytes]:
    """``(status, body)`` of a PUT to the presigned URL, refusals included."""
    request = urllib.request.Request(
        url, data=data, method="PUT",
        headers={"Content-Type": "application/zip", "x-amz-checksum-sha256": checksum},
    )
    try:
        with urllib.request.urlopen(request, context=_ssl_context(ctx.http_verify),
                                    timeout=60) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _cap(ctx, budget: float) -> float:
    left = ctx.time_left()
    return budget if left is None else max(5.0, min(budget, left - 30.0))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The presigned URL of a source upload accepts only the zip whose digest the upload was
    created with: another zip is refused as BadDigest and leaves the size at 0, the declared one lands.
    """
    amp = ctx.client("amplifygen3")
    marker = ctx.unique_name("page-")
    declared = _archive(f"<html><body>{marker} declared</body></html>")
    other = _archive(f"<html><body>{marker} substituted</body></html>")
    digest = _b64_sha256(declared)
    assert digest != _b64_sha256(other), "the two archives share a digest"

    created = amp.create_source_upload(ZipUpload={"Digest": digest})
    upload_id = created["SourceUploadId"]
    ctx.on_cleanup(_teardown(lambda: amp.delete_source_upload(SourceUploadId=upload_id),
                             "ResourceNotFoundException"))
    assert upload_id and len(upload_id) <= 128 and all(
        c.isascii() and (c.isalnum() or c == "-") for c in upload_id
    ), f"SourceUploadId {upload_id!r}"
    zip_upload = created["ZipUpload"]
    assert zip_upload["Digest"] == digest, f"Digest echoed as {zip_upload['Digest']!r}"
    parts = urlsplit(zip_upload["UploadUrl"])
    shown = f"{parts.scheme}://{parts.netloc}{parts.path}"
    assert parts.scheme == "https" and parts.hostname, f"UploadUrl is not an https URL: {shown}"
    assert upload_id in parts.path, f"UploadUrl path does not carry the upload id: {shown}"
    assert len(zip_upload["UploadUrl"]) <= 2048, f"UploadUrl is {len(zip_upload['UploadUrl'])} long"
    url = ctx.endpoint_url(zip_upload["UploadUrl"])

    status, body = _put(ctx, url, other, digest)
    assert status == 400, f"the substituted zip was answered {status}: {body[:300]!r}"
    error = ET.fromstring(body)
    got = (error.findtext("Code"), error.findtext("Message"))
    assert got == ("BadDigest", "The SHA256 you specified did not match the calculated checksum."), (
        f"the substituted zip was refused with {got!r}"
    )
    for _ in range(_FROZEN_READS):
        size = amp.get_source_upload(SourceUploadId=upload_id)["SizeInBytes"]
        assert size == 0, f"after the refused PUT the upload reports {size!r} bytes"
        time.sleep(2)

    status, body = _put(ctx, url, declared, digest)
    assert status == 200, f"the declared zip was answered {status}: {body[:300]!r}"
    deadline = time.monotonic() + _cap(ctx, _SIZE_WAIT_S)
    while True:
        size = amp.get_source_upload(SourceUploadId=upload_id)["SizeInBytes"]
        if size == len(declared):
            break
        assert time.monotonic() < deadline, (
            f"after the declared zip the upload reports {size!r} bytes, not {len(declared)}"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
