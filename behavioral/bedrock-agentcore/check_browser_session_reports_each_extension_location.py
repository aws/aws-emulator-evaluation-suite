"""browser-session-reports-each-extension-location."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-reports-each-extension-location"
GROUP = "browser-extensions"
SERVICES = ["bedrock-agentcore"]

# The built-in browser AWS provides in every Region it serves; no create call precedes it.
_BROWSER = "aws.browser.v1"
# BrowserSessionId in the service model.
_SESSION_ID = re.compile(r"[0-9a-zA-Z]{1,40}")


def _cleanup(undo, *already_gone: str):
    """Wrap ``undo`` so any failure but the resource's own not-found codes raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in already_gone:
                raise

    return call


def _extension(title: str, version: str) -> bytes:
    """A permission-free Manifest V3 extension, manifest.json at the archive root."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(
            {"manifest_version": 3, "name": title, "version": version}))
    return buf.getvalue()


def _versioned_bucket(ctx, s3) -> str:
    """A tagged, versioned bucket; every version is deleted before the bucket at cleanup."""
    bucket = ctx.unique_name("sim2real-brloc").lower()[:63]
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)

    def purge() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_cleanup(purge, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A browser session started with two extension entries, one pinned to an older S3 object
    version, becomes READY and reports both locations, in order, with the pinned versionId.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-tool-troubleshooting.html
    """
    data, s3 = ctx.client("bedrock-agentcore"), ctx.client("s3")
    bucket = _versioned_bucket(ctx, s3)
    plain_key = f"plain/{uuid.uuid4().hex[:10]}.zip"
    pinned_key = f"pinned/{uuid.uuid4().hex[:10]}.zip"

    s3.put_object(Bucket=bucket, Key=plain_key, Body=_extension("sim2real plain", "1.0"),
                  ContentType="application/zip")
    first = s3.put_object(Bucket=bucket, Key=pinned_key, Body=_extension("sim2real pinned", "1.0"),
                          ContentType="application/zip")["VersionId"]
    second = s3.put_object(Bucket=bucket, Key=pinned_key,
                           Body=_extension("sim2real pinned", "1.1"),
                           ContentType="application/zip")["VersionId"]
    assert first != second, "two writes to one key in a versioned bucket returned one VersionId"

    sent = [
        {"location": {"s3": {"bucket": bucket, "prefix": plain_key}}},
        {"location": {"s3": {"bucket": bucket, "prefix": pinned_key, "versionId": first}}},
    ]
    started = data.start_browser_session(
        browserIdentifier=_BROWSER, name=ctx.unique_name("sim2real-brloc")[:100],
        sessionTimeoutSeconds=300, extensions=sent)
    session = started["sessionId"]

    def stop_if_live() -> None:
        # The body stops the session itself; a second stop of a TERMINATED one is a conflict.
        state = data.get_browser_session(browserIdentifier=_BROWSER, sessionId=session)["status"]
        if state != "TERMINATED":
            data.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session)

    ctx.on_cleanup(_cleanup(stop_if_live, "ResourceNotFoundException"))
    assert isinstance(session, str) and _SESSION_ID.fullmatch(session), (
        f"sessionId is not 1-40 alphanumerics: {type(session).__name__} of {len(str(session))}")

    deadline = time.monotonic() + 120
    view = data.get_browser_session(browserIdentifier=_BROWSER, sessionId=session)
    while view["status"] != "READY" and time.monotonic() < deadline:
        time.sleep(2)
        view = data.get_browser_session(browserIdentifier=_BROWSER, sessionId=session)
    assert view["status"] == "READY", f"the two-extension session settled {view['status']!r}"
    assert view.get("extensions") == sent, (
        f"GetBrowserSession reported extensions {view.get('extensions')!r}, expected {sent!r}")

    data.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session)
    deadline = time.monotonic() + 120
    after = data.get_browser_session(browserIdentifier=_BROWSER, sessionId=session)
    while after["status"] != "TERMINATED" and time.monotonic() < deadline:
        time.sleep(2)
        after = data.get_browser_session(browserIdentifier=_BROWSER, sessionId=session)
    assert after["status"] == "TERMINATED", f"the stopped session settled {after['status']!r}"
    assert after.get("extensions") == sent, (
        f"after the stop GetBrowserSession reported extensions {after.get('extensions')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
