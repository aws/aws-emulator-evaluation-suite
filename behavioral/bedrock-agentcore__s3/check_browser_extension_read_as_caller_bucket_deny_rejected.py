"""browser-extension-read-as-caller-bucket-deny-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-extension-read-as-caller-bucket-deny-rejected"
GROUP = "browser-extensions"
SERVICES = ["bedrock-agentcore", "s3"]

# AWS's managed browser, present in every Region the tool serves.
_TOOL = "aws.browser.v1"


def _gone_ok(undo, *gone_codes: str):
    """Cleanup wrapper: the listed not-found codes pass, every other failure raises."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return runner


def _refused(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the session start was expected to be refused, AWS answered {out!r}")


def _zip_with_manifest(title: str) -> bytes:
    """An empty Manifest V3 extension: only manifest.json, at the root of the archive."""
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as arc:
        arc.writestr("manifest.json", json.dumps(
            {"manifest_version": 3, "name": title, "version": "0.3"}))
    return raw.getvalue()


def _own_bucket(ctx, s3) -> str:
    """A tagged bucket; its policy, objects and then the bucket go at cleanup."""
    name = ctx.unique_name("sim2real-xsvc-extdeny").lower()[:63]
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_and_drop() -> None:
        s3.delete_bucket_policy(Bucket=name)
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_gone_ok(empty_and_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _stop(agc, session_id: str) -> None:
    """Stop the session unless it already reads TERMINATED."""
    status = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=session_id)["status"]
    if status != "TERMINATED":
        agc.stop_browser_session(browserIdentifier=_TOOL, sessionId=session_id)


def _settled(agc, session_id: str, want: str) -> dict:
    """GetBrowserSession polled for at most 120 s until its status is ``want``."""
    limit = time.monotonic() + 120
    seen = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
    while seen["status"] != want and time.monotonic() < limit:
        time.sleep(2)
        seen = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
    return seen


def _names_listed(agc) -> set:
    """Every session name the managed browser lists, over all pages."""
    found, cursor = set(), None
    while True:
        extra = {"nextToken": cursor} if cursor else {}
        page = agc.list_browser_sessions(browserIdentifier=_TOOL, maxResults=100, **extra)
        found.update(entry.get("name") for entry in page.get("items", []))
        cursor = page.get("nextToken")
        if not cursor:
            return found


def _caller_get(s3, bucket: str, key: str) -> str:
    """'read' when the caller can GetObject the key, else the S3 error code."""
    try:
        s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "read"


def _await_read_outcome(s3, bucket: str, key: str, want: str) -> None:
    """Poll the caller's own GetObject until it answers ``want``: bucket policies propagate."""
    outcome = _caller_get(s3, bucket, key)
    for attempt in range(10):
        if outcome == want:
            return
        time.sleep(min(2 * 2 ** attempt, 12))
        outcome = _caller_get(s3, bucket, key)
    assert outcome == want, f"the caller's GetObject answered {outcome!r}, waiting for {want!r}"


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartBrowserSession fetches extension zips from S3 with the caller's credentials: a bucket
    policy denying that caller s3:GetObject on the zip refuses the session and starts none, and
    the identical request starts a READY session once the deny is removed.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-extensions.html
    """
    agc, s3 = ctx.client("bedrock-agentcore"), ctx.client("s3")
    who = ctx.client("sts").get_caller_identity()["UserId"]
    bucket = _own_bucket(ctx, s3)
    key = "addons/guarded/extension.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=_zip_with_manifest("sim2real guarded addon"),
                  ContentType="application/zip")
    entry = {"location": {"s3": {"bucket": bucket, "prefix": key}}}

    def launch(label: str) -> str:
        sid = agc.start_browser_session(
            browserIdentifier=_TOOL, name=label, sessionTimeoutSeconds=300,
            extensions=[entry])["sessionId"]
        assert re.fullmatch(r"[0-9a-zA-Z]{1,40}", sid), (
            f"StartBrowserSession returned a {len(sid)}-character sessionId of another shape")
        return sid

    before_name = ctx.unique_name("sim2real-xsvc-extdeny-pre")[:100]
    before = launch(before_name)
    ctx.on_cleanup(_gone_ok(lambda sid=before: _stop(agc, sid), "ResourceNotFoundException"))
    view = _settled(agc, before, "READY")
    assert view["status"] == "READY", f"the session before any deny settled {view['status']!r}"

    deny = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoExtensionReadForThisCaller",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/{key}",
            "Condition": {"StringEquals": {"aws:userid": who}},
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(deny))
    _await_read_outcome(s3, bucket, key, "AccessDenied")

    denied_name = ctx.unique_name("sim2real-xsvc-extdeny-no")[:100]
    code, message = _refused(lambda: launch(denied_name))
    shown = message.replace(bucket, "<bucket>").replace(key, "<key>")
    assert (code, shown) == (
        "ValidationException",
        "Access denied to S3 object - bucket: <bucket>, key: <key>. Verify that the caller has"
        " permission to access this bucket and is the bucket owner.",
    ), f"an extension the caller may not read was answered {(code, message)!r}"
    listed = _names_listed(agc)
    assert before_name in listed, "the session started before the deny is not listed"
    assert denied_name not in listed, "the refused session is listed by ListBrowserSessions"

    s3.delete_bucket_policy(Bucket=bucket)
    _await_read_outcome(s3, bucket, key, "read")
    after_name = ctx.unique_name("sim2real-xsvc-extdeny-post")[:100]
    after = launch(after_name)
    ctx.on_cleanup(_gone_ok(lambda sid=after: _stop(agc, sid), "ResourceNotFoundException"))
    view = _settled(agc, after, "READY")
    assert view["status"] == "READY", f"the session after the deny was lifted settled {view['status']!r}"
    assert view.get("extensions") == [entry], (
        f"GetBrowserSession reported extensions {view.get('extensions')!r}, expected {[entry]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
