"""browser-session-extension-missing-object-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-extension-missing-object-rejected"
GROUP = "browser-extensions"
SERVICES = ["bedrock-agentcore"]

# The built-in browser AWS provides in every Region it serves; no create call precedes it.
_BROWSER = "aws.browser.v1"
# BrowserSessionId in the service model.
_SESSION_ID = re.compile(r"[0-9a-zA-Z]{1,40}")


def _teardown(undo, *gone: str):
    """Run ``undo``; only the named not-found codes mean the resource was already gone."""

    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return wrapped


def _extension_zip(label: str) -> bytes:
    """A Manifest V3 extension with no permissions, packed with manifest.json at the zip root."""
    manifest = {"manifest_version": 3, "name": label, "version": "1.0",
                "description": "Adds nothing; present only to be loaded."}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
    return buf.getvalue()


def _bucket_with_extension(ctx, s3, key: str) -> str:
    """Create a tagged bucket holding one extension zip at ``key``; emptied and deleted at cleanup."""
    bucket = ctx.unique_name("sim2real-brext").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def drop() -> None:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=_extension_zip("sim2real probe extension"),
                  ContentType="application/zip")
    return bucket


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected StartBrowserSession to be refused, it answered {answer!r}")


def _session_names(data) -> set:
    """Names of every session of the built-in browser, across all pages."""
    names, token = set(), None
    while True:
        page = data.list_browser_sessions(browserIdentifier=_BROWSER, maxResults=100,
                                          **({"nextToken": token} if token else {}))
        names.update(item.get("name") for item in page.get("items", []))
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A browser session whose extension names an S3 key that holds no object is refused and no
    session starts, while the same bucket's existing extension zip starts a session reporting it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-tool-troubleshooting.html
    """
    data, s3 = ctx.client("bedrock-agentcore"), ctx.client("s3")
    key = f"extensions/{uuid.uuid4().hex[:10]}.zip"
    bucket = _bucket_with_extension(ctx, s3, key)
    missing = f"extensions/{uuid.uuid4().hex[:10]}.zip"

    refused_name = ctx.unique_name("sim2real-brext-no")[:100]
    got = _refusal(lambda: data.start_browser_session(
        browserIdentifier=_BROWSER, name=refused_name, sessionTimeoutSeconds=300,
        extensions=[{"location": {"s3": {"bucket": bucket, "prefix": missing}}}]))
    code, message = got
    assert code == "ValidationException", f"a missing extension object was answered {got!r}"
    assert message.startswith("S3 object not found - bucket: ") and message.endswith(
        f"key: {missing}"), f"a missing extension object was answered {got!r}"
    assert bucket in message, f"the refusal does not name the bucket: {message!r}"

    name = ctx.unique_name("sim2real-brext-ok")[:100]
    started = data.start_browser_session(
        browserIdentifier=_BROWSER, name=name, sessionTimeoutSeconds=300,
        extensions=[{"location": {"s3": {"bucket": bucket, "prefix": key}}}])
    session = started["sessionId"]
    ctx.on_cleanup(_teardown(lambda: data.stop_browser_session(
        browserIdentifier=_BROWSER, sessionId=session), "ResourceNotFoundException"))
    assert isinstance(session, str) and _SESSION_ID.fullmatch(session), (
        f"sessionId is not 1-40 alphanumerics: {type(session).__name__} of {len(str(session))}")

    deadline = time.monotonic() + 120
    view = data.get_browser_session(browserIdentifier=_BROWSER, sessionId=session)
    while view["status"] != "READY" and time.monotonic() < deadline:
        time.sleep(2)
        view = data.get_browser_session(browserIdentifier=_BROWSER, sessionId=session)
    assert view["status"] == "READY", f"the session with an extension settled {view['status']!r}"
    assert view.get("extensions") == [{"location": {"s3": {"bucket": bucket, "prefix": key}}}], (
        f"GetBrowserSession reported extensions {view.get('extensions')!r}")

    names = _session_names(data)
    assert name in names, "the accepted session is missing from ListBrowserSessions"
    assert refused_name not in names, "the refused session appears in ListBrowserSessions"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
