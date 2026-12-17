"""source-upload-url-refuses-a-zip-that-differs-from-its-digest."""
from __future__ import annotations

import base64
import hashlib
import io
import re
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'source-upload-url-refuses-a-zip-that-differs-from-its-digest'
GROUP = 'source-uploads'
SERVICES = ['amplifygen3']


def _archive(text: str) -> bytes:
    """A deterministic zip holding one ``index.html`` with ``text``."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr(zipfile.ZipInfo("index.html", date_time=(2022, 3, 15, 8, 30, 0)), text)
    return out.getvalue()


def _context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _upload(url: str, payload: bytes, checksum: str, verify) -> tuple[int, str]:
    """Send ``payload`` to the presigned ``url`` with its signed headers; status and body text."""
    req = urllib.request.Request(url, data=payload, method="PUT", headers={
        "Content-Type": "application/zip",
        "x-amz-checksum-sha256": checksum,
    })
    try:
        with urllib.request.urlopen(req, timeout=30, context=_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _xml_field(text: str, name: str) -> str | None:
    found = re.search(rf"<{name}>(.*?)</{name}>", text, re.S)
    return found.group(1) if found else None


def _cleanup_upload(gen3, upload_id: str):
    def undo() -> None:
        try:
            gen3.delete_source_upload(SourceUploadId=upload_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A source upload's URL accepts only the zip whose SHA-256 the upload was created with:
    other bytes under that checksum are refused and store nothing, the declared zip then lands.
    """
    gen3 = ctx.client("amplifygen3")
    declared = _archive("<p>the declared build</p>\n")
    other = _archive("<p>a different and longer build</p>\n")
    assert len(other) != len(declared), "the two archives must differ in length"
    checksum = base64.b64encode(hashlib.sha256(declared).digest()).decode()

    made = gen3.create_source_upload(ZipUpload={"Digest": checksum})
    upload_id = made["SourceUploadId"]
    ctx.on_cleanup(_cleanup_upload(gen3, upload_id))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", upload_id), (
        f"SourceUploadId {upload_id!r} is not a UUID")
    url = ctx.endpoint_url(made["ZipUpload"]["UploadUrl"])

    status, text = _upload(url, other, checksum, ctx.http_verify)
    refusal = (status, _xml_field(text, "Code"), _xml_field(text, "Message"))
    assert refusal == (
        400, "BadDigest", "The SHA256 you specified did not match the calculated checksum."), (
        f"a zip that differs from the declared SHA-256 got {refusal!r}")
    settle = time.monotonic() + 10.0
    while True:
        unchanged = gen3.get_source_upload(SourceUploadId=upload_id)["SizeInBytes"]
        assert unchanged == 0, f"the refused PUT left the upload at {unchanged!r} bytes, expected 0"
        if time.monotonic() > settle:
            break
        time.sleep(1.0)

    status, text = _upload(url, declared, checksum, ctx.http_verify)
    assert status == 200, f"the declared zip was refused with {status}: {text[:300]!r}"
    stop = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 150.0) - 60.0))
    pause = 0.5
    while True:
        stored = gen3.get_source_upload(SourceUploadId=upload_id)["SizeInBytes"]
        if stored or time.monotonic() > stop:
            break
        time.sleep(pause)
        pause = min(pause * 2, 2.0)
    assert stored == len(declared), (
        f"after the declared zip's PUT the upload reports {stored!r} bytes, expected {len(declared)}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
