"""browser-extension-zip-over-ten-mib-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-extension-zip-over-ten-mib-rejected"
GROUP = "browser-extensions"
SERVICES = ["bedrock-agentcore", "s3"]

# AWS's managed browser, present in every Region the tool serves.
_TOOL = "aws.browser.v1"
# The documented per-extension file size limit, in bytes.
_LIMIT = 10 * 1024 * 1024
# A fixed member timestamp keeps the archive bytes identical across runs.
_STAMP = (2024, 1, 1, 0, 0, 0)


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


def _archive(padding: int) -> bytes:
    """A Manifest V3 extension plus one stored (uncompressed) filler file of ``padding`` bytes."""
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as arc:
        manifest = zipfile.ZipInfo("manifest.json", date_time=_STAMP)
        arc.writestr(manifest, json.dumps(
            {"manifest_version": 3, "name": "sim2real sized addon", "version": "1.0"}))
        filler = zipfile.ZipInfo("filler.bin", date_time=_STAMP)
        arc.writestr(filler, b"\0" * padding, compress_type=zipfile.ZIP_STORED)
    return raw.getvalue()


def _archive_of(total: int) -> bytes:
    """An extension zip of exactly ``total`` bytes; stored members make the size additive."""
    frame = len(_archive(0))
    body = _archive(total - frame)
    assert len(body) == total, f"built a {len(body)}-byte archive, wanted {total}"
    return body


def _own_bucket(ctx, s3) -> str:
    """A tagged bucket; its objects and then the bucket go at cleanup."""
    name = ctx.unique_name("sim2real-xsvc-extsize").lower()[:63]
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_and_drop() -> None:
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An extension zip one byte over 10 MiB in S3 refuses StartBrowserSession and starts no
    session, while a zip of exactly 10 MiB in the same bucket starts a READY session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-extensions.html
    """
    agc, s3 = ctx.client("bedrock-agentcore"), ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    sizes = {"addons/at-limit.zip": _LIMIT, "addons/over-limit.zip": _LIMIT + 1}
    for key, size in sizes.items():
        s3.put_object(Bucket=bucket, Key=key, Body=_archive_of(size),
                      ContentType="application/zip")
        stored = s3.head_object(Bucket=bucket, Key=key)["ContentLength"]
        assert stored == size, f"{key} stored {stored} bytes, wrote {size}"

    def launch(label: str, key: str) -> str:
        sid = agc.start_browser_session(
            browserIdentifier=_TOOL, name=label, sessionTimeoutSeconds=300,
            extensions=[{"location": {"s3": {"bucket": bucket, "prefix": key}}}])["sessionId"]
        assert re.fullmatch(r"[0-9a-zA-Z]{1,40}", sid), (
            f"StartBrowserSession returned a {len(sid)}-character sessionId of another shape")
        return sid

    over_name = ctx.unique_name("sim2real-xsvc-extsize-over")[:100]
    code, message = _refused(lambda: launch(over_name, "addons/over-limit.zip"))
    shown = message.replace(bucket, "<bucket>")
    assert (code, shown) == (
        "ValidationException",
        f"File size exceeds 10 MB limit for bucket: <bucket>, key: addons/over-limit.zip."
        f" Current size: {_LIMIT + 1:,} bytes",
    ), (
        f"a {_LIMIT + 1}-byte extension was answered {(code, message)!r}")

    edge_name = ctx.unique_name("sim2real-xsvc-extsize-edge")[:100]
    edge = launch(edge_name, "addons/at-limit.zip")
    ctx.on_cleanup(_gone_ok(lambda sid=edge: _stop(agc, sid), "ResourceNotFoundException"))
    view = _settled(agc, edge, "READY")
    assert view["status"] == "READY", f"the {_LIMIT}-byte extension session settled {view['status']!r}"
    want = [{"location": {"s3": {"bucket": bucket, "prefix": "addons/at-limit.zip"}}}]
    assert view.get("extensions") == want, (
        f"GetBrowserSession reported extensions {view.get('extensions')!r}, expected {want!r}")

    listed = _names_listed(agc)
    assert edge_name in listed, "the session at the size limit is not listed"
    assert over_name not in listed, "the refused oversized session is listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
