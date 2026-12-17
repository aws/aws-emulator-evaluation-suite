"""source-upload-records-presigned-zip-size."""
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
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'source-upload-records-presigned-zip-size'
GROUP = 'source-uploads'
SERVICES = ['amplifygen3']

_SIZE_WAIT_S = 120
_GONE_WAIT_S = 120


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


def _site_zip(page: str) -> bytes:
    """A one-page static site with a fixed timestamp, so its bytes and digest are stable."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(zipfile.ZipInfo("index.html", (2024, 1, 1, 0, 0, 0)), page)
    return buf.getvalue()


def _cap(ctx, budget: float) -> float:
    left = ctx.time_left()
    return budget if left is None else max(5.0, min(budget, left - 30.0))


def _listed_ids(amp) -> set[str]:
    ids: set[str] = set()
    token = None
    for _ in range(50):
        page = amp.list_source_uploads(**({"NextToken": token} if token else {}))
        ids.update(item["SourceUploadId"] for item in page["SourceUploads"])
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError("ListSourceUploads kept returning a NextToken after 50 pages")


def _poll(read, done, budget: float, what: str):
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _read_outcome(fn) -> tuple[str, str]:
    """``(code, message)`` the read raises, or ``("found", "")`` while it still succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "found", ""


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A zip PUT to a source upload's presigned URL is what the upload then reports: its size
    is 0 until the upload and the zip's byte count after; it lists until deleted, then is
    ResourceNotFoundException to a read and to a second delete.
    """
    amp = ctx.client("amplifygen3")
    archive = _site_zip(f"<html><body>{ctx.unique_name('page-')}</body></html>")
    digest = base64.b64encode(hashlib.sha256(archive).digest()).decode()

    created = amp.create_source_upload(ZipUpload={"Digest": digest})
    upload_id = created["SourceUploadId"]
    ctx.on_cleanup(_teardown(lambda: amp.delete_source_upload(SourceUploadId=upload_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,128}", upload_id), f"SourceUploadId {upload_id!r}"
    zip_upload = created["ZipUpload"]
    assert zip_upload["Digest"] == digest, f"Digest echoed as {zip_upload['Digest']!r}"
    url = urlsplit(zip_upload["UploadUrl"])
    shown = f"{url.scheme}://{url.netloc}{url.path}"
    assert url.scheme == "https" and url.hostname, f"UploadUrl is not an https URL: {shown}"
    assert upload_id in url.path, f"UploadUrl path does not carry the upload id: {shown}"
    assert len(zip_upload["UploadUrl"]) <= 2048, f"UploadUrl is {len(zip_upload['UploadUrl'])} long"
    assert zip_upload["UrlExpiresAt"] <= created["UploadExpiresAt"], (
        f"the URL expires at {zip_upload['UrlExpiresAt']!r}, after the upload itself "
        f"({created['UploadExpiresAt']!r})"
    )

    before = amp.get_source_upload(SourceUploadId=upload_id)
    assert before["SourceUploadId"] == upload_id, f"GetSourceUpload id {before['SourceUploadId']!r}"
    assert before["SizeInBytes"] == 0, f"size before any upload was {before['SizeInBytes']!r}"
    assert before["ZipUpload"]["Digest"] == digest, f"Digest read back {before['ZipUpload']!r}"

    request = urllib.request.Request(
        ctx.endpoint_url(zip_upload["UploadUrl"]), data=archive, method="PUT",
        headers={"Content-Type": "application/zip", "x-amz-checksum-sha256": digest},
    )
    try:
        with urllib.request.urlopen(request, context=_ssl_context(ctx.http_verify),
                                    timeout=60) as resp:
            status = resp.status
    except urllib.error.HTTPError as exc:
        raise AssertionError(f"PUT to the upload URL answered {exc.code}: {exc.read()[:300]!r}")
    assert status == 200, f"PUT to the upload URL answered {status}"

    after = _poll(lambda: amp.get_source_upload(SourceUploadId=upload_id),
                  lambda r: r["SizeInBytes"] == len(archive), _cap(ctx, _SIZE_WAIT_S),
                  f"SizeInBytes == {len(archive)}")
    assert after["UploadExpiresAt"] == created["UploadExpiresAt"], (
        f"UploadExpiresAt moved from {created['UploadExpiresAt']!r} to {after['UploadExpiresAt']!r}"
    )
    _poll(lambda: upload_id in _listed_ids(amp), bool, _cap(ctx, _SIZE_WAIT_S),
          "the new upload appearing in ListSourceUploads")

    deleted = amp.delete_source_upload(SourceUploadId=upload_id)
    assert deleted["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"DeleteSourceUpload answered {deleted['ResponseMetadata']['HTTPStatusCode']}"
    )
    gone = _poll(lambda: _read_outcome(lambda: amp.get_source_upload(SourceUploadId=upload_id)),
                 lambda e: e[0] != "found", _cap(ctx, _GONE_WAIT_S),
                 "GetSourceUpload not found")
    assert gone == ("ResourceNotFoundException", "SourceUpload not found."), (
        f"reading the deleted upload gave {gone!r}"
    )
    _poll(lambda: upload_id in _listed_ids(amp), lambda listed: not listed,
          _cap(ctx, _GONE_WAIT_S), "the deleted upload leaving ListSourceUploads")
    again = _read_outcome(lambda: amp.delete_source_upload(SourceUploadId=upload_id))
    assert again == ("ResourceNotFoundException", "SourceUpload not found."), (
        f"deleting the upload a second time gave {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
