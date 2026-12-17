"""browser-session-extension-non-zip-content-type-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-extension-non-zip-content-type-rejected"
GROUP = "browser-extensions"
SERVICES = ["bedrock-agentcore"]

# The built-in browser AWS provides in every Region it serves; no create call precedes it.
_BROWSER = "aws.browser.v1"
# BrowserSessionId in the service model.
_SESSION_ID = re.compile(r"[0-9a-zA-Z]{1,40}")


def _guarded(undo, *absent: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _packed_extension() -> bytes:
    """A permission-free Manifest V3 extension zip with manifest.json at its root."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(
            {"manifest_version": 3, "name": "sim2real content type probe", "version": "2.0"}))
    return buf.getvalue()


def _error_of(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected StartBrowserSession to be refused, it answered {answer!r}")


def _listed(data, name: str) -> bool:
    """Whether any page of the built-in browser's sessions carries ``name``."""
    token = None
    while True:
        extra = {"nextToken": token} if token else {}
        page = data.list_browser_sessions(browserIdentifier=_BROWSER, maxResults=100, **extra)
        if any(item.get("name") == name for item in page.get("items", [])):
            return True
        token = page.get("nextToken")
        if not token:
            return False


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An extension zip stored with a Content-Type other than application/zip is refused and no
    session starts; the same bytes re-stored as application/zip start a READY session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-tool-troubleshooting.html
    """
    data, s3 = ctx.client("bedrock-agentcore"), ctx.client("s3")
    bucket = ctx.unique_name("sim2real-brctype").lower()[:63]
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def empty_then_delete() -> None:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_guarded(empty_then_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = f"ext/{uuid.uuid4().hex[:10]}.zip"
    body = _packed_extension()
    s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="application/octet-stream")
    location = {"location": {"s3": {"bucket": bucket, "prefix": key}}}

    refused_name = ctx.unique_name("sim2real-brctype-no")[:100]
    got = _error_of(lambda: data.start_browser_session(
        browserIdentifier=_BROWSER, name=refused_name, sessionTimeoutSeconds=300,
        extensions=[location]))
    code, message = got
    assert code == "ValidationException", f"an octet-stream extension object was answered {got!r}"
    assert message.startswith(
        "File must have application/zip content type for bucket: ") and message.endswith(
        ". Found: application/octet-stream"), f"an octet-stream extension object was answered {got!r}"
    assert bucket in message and key in message, (
        f"the refusal does not name the bucket and key: {message!r}")
    assert not _listed(data, refused_name), "the refused session appears in ListBrowserSessions"

    s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="application/zip")
    stored = s3.head_object(Bucket=bucket, Key=key)["ContentType"]
    assert stored == "application/zip", f"the re-stored object reads back as {stored!r}"

    name = ctx.unique_name("sim2real-brctype-ok")[:100]
    session = data.start_browser_session(
        browserIdentifier=_BROWSER, name=name, sessionTimeoutSeconds=300,
        extensions=[location])["sessionId"]
    ctx.on_cleanup(_guarded(lambda: data.stop_browser_session(
        browserIdentifier=_BROWSER, sessionId=session), "ResourceNotFoundException"))
    assert isinstance(session, str) and _SESSION_ID.fullmatch(session), (
        f"sessionId is not 1-40 alphanumerics: {type(session).__name__} of {len(str(session))}")

    deadline = time.monotonic() + 120
    status = data.get_browser_session(browserIdentifier=_BROWSER, sessionId=session)["status"]
    while status != "READY" and time.monotonic() < deadline:
        time.sleep(2)
        status = data.get_browser_session(browserIdentifier=_BROWSER, sessionId=session)["status"]
    assert status == "READY", f"the session with the application/zip extension settled {status!r}"
    assert _listed(data, name), "the accepted session is missing from ListBrowserSessions"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
