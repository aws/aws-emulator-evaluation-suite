"""source-upload-records-the-size-of-the-zip-put-to-its-url."""
from __future__ import annotations

import base64
import hashlib
import io
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'source-upload-records-the-size-of-the-zip-put-to-its-url'
GROUP = 'source-uploads'
SERVICES = ['amplifygen3']

_PAGE = "<!doctype html><title>notes</title><p>prebuilt page for an upload</p>\n"


def _site_zip() -> bytes:
    """A one-file zip with a fixed timestamp, so its bytes and digest are the same every run."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr(zipfile.ZipInfo("index.html", date_time=(2021, 6, 1, 12, 0, 0)), _PAGE)
    return buf.getvalue()


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _put(url: str, data: bytes, digest: str, verify) -> tuple[int, str]:
    """PUT ``data`` to a presigned URL with the headers it signs; ``(status, body text)``."""
    request = urllib.request.Request(url, data=data, method="PUT", headers={
        "Content-Type": "application/zip",
        "x-amz-checksum-sha256": digest,
    })
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(verify)) as reply:
            return reply.status, reply.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A zip PUT to a source upload's presigned URL with its signed SHA-256 checksum is stored:
    the upload then reads and lists with the zip's exact byte size, and is gone once deleted.
    """
    gen3 = ctx.client("amplifygen3")
    body = _site_zip()
    digest = base64.b64encode(hashlib.sha256(body).digest()).decode()

    created = gen3.create_source_upload(ZipUpload={"Digest": digest})
    upload_id = created["SourceUploadId"]
    ctx.on_cleanup(_teardown(lambda: gen3.delete_source_upload(SourceUploadId=upload_id),
                             "ResourceNotFoundException"))
    assert len(upload_id) == 36 and upload_id.count("-") == 4, (
        f"SourceUploadId {upload_id!r} is not a UUID")
    assert created["ZipUpload"]["Digest"] == digest, (
        f"CreateSourceUpload echoed digest {created['ZipUpload']['Digest']!r}, sent {digest!r}")

    before = gen3.get_source_upload(SourceUploadId=upload_id)
    assert before["SizeInBytes"] == 0, (
        f"an upload nothing was PUT to reports {before['SizeInBytes']!r} bytes, expected 0")

    status, text = _put(ctx.endpoint_url(created["ZipUpload"]["UploadUrl"]), body, digest,
                        ctx.http_verify)
    assert status == 200, f"PUT of the zip to its presigned URL answered {status}: {text[:300]!r}"

    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 150.0) - 60.0))
    size = 0
    pause = 0.5
    while True:
        got = gen3.get_source_upload(SourceUploadId=upload_id)
        size = got["SizeInBytes"]
        if size or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 2.0)
    assert size == len(body), (
        f"after the PUT GetSourceUpload reports {size!r} bytes, the zip is {len(body)}")
    assert got["SourceUploadId"] == upload_id and got["ZipUpload"]["Digest"] == digest, (
        f"GetSourceUpload returned id/digest {got['SourceUploadId']!r}/{got['ZipUpload']['Digest']!r}")

    listed = [s for page in gen3.get_paginator("list_source_uploads").paginate()
              for s in page["SourceUploads"] if s["SourceUploadId"] == upload_id]
    assert [s["SizeInBytes"] for s in listed] == [len(body)], (
        f"ListSourceUploads shows this upload as {listed!r}, expected one entry of {len(body)} bytes")

    gen3.delete_source_upload(SourceUploadId=upload_id)
    remaining = [s["SourceUploadId"] for page in gen3.get_paginator("list_source_uploads").paginate()
                 for s in page["SourceUploads"] if s["SourceUploadId"] == upload_id]
    assert remaining == [], f"a deleted upload still lists: {remaining!r}"
    try:
        gone = gen3.get_source_upload(SourceUploadId=upload_id)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err.get("Message")) == (
            "ResourceNotFoundException", "SourceUpload not found."), (
            f"reading a deleted upload gave {err['Code']!r}: {err.get('Message')!r}")
    else:
        raise AssertionError(f"a deleted upload still reads: {gone.get('SourceUploadId')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
