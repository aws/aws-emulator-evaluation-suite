"""browser-session-policy-version-id-reads-noncurrent-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-policy-version-id-reads-noncurrent-version"
GROUP = "enterprise-policy"
SERVICES = ["bedrock-agentcore", "s3"]

_BROWSER = "aws.browser.v1"  # the AWS-managed default browser; no Browser resource is created


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _versioned_bucket(ctx, s3) -> str:
    """A versioned bucket whose teardown removes every version and delete marker, then the bucket."""
    bucket = ctx.unique_name("sim2real-agc-ver-")[:63].lower()
    params = {"Bucket": bucket}
    # us-east-1 is the one Region CreateBucket takes without a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop() -> None:
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _end_session(bac, session_id: str) -> None:
    """Stop the session unless it already terminated; a session that is gone counts as stopped."""
    try:
        status = bac.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)["status"]
        if status != "TERMINATED":
            bac.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise



def _listed_names(bac) -> set[str]:
    """Names of the default browser's sessions of any status, across every page of the list."""
    names: set[str] = set()
    kwargs = {"browserIdentifier": _BROWSER, "maxResults": 100}
    for _ in range(20):
        page = bac.list_browser_sessions(**kwargs)
        names.update(item.get("name", "") for item in page["items"])
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError("ListBrowserSessions still returned a nextToken after 20 pages")


def _listed_without(bac, started: str, refused: str) -> None:
    """Read the session list until the started session shows in it, then require the refused
    request's name to be missing from that same read."""
    deadline = time.monotonic() + 60
    while True:
        names = _listed_names(bac)
        if started in names:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"started session {started!r} was not listed within 60 s")
        time.sleep(2)
    assert refused not in names, f"the refused request left a session named {refused!r} listed"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An enterprise policy location with a versionId reads that S3 object version: after the key
    is deleted behind a delete marker, the versionless location is refused and starts no session,
    while the pinned version still starts a session that reports the versionId it was given.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-enterprise-policies.html
    """
    s3 = ctx.client("s3")
    bac = ctx.client("bedrock-agentcore")
    bucket = _versioned_bucket(ctx, s3)
    key = "policies/pinned/recommended.json"

    first = s3.put_object(
        Bucket=bucket, Key=key, Body=json.dumps({"BookmarkBarEnabled": True}).encode(),
        ContentType="application/json",
    )
    version_id = first["VersionId"]
    marker = s3.delete_object(Bucket=bucket, Key=key)
    assert marker.get("DeleteMarker") is True, (
        f"deleting a key in a versioned bucket did not report a delete marker: {marker!r}"
    )
    # The current version is now the delete marker, so a versionless read finds nothing.
    head_code, _ = _error(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert head_code == "404", f"HeadObject behind the delete marker answered {head_code!r}"
    pinned_head = s3.head_object(Bucket=bucket, Key=key, VersionId=version_id)
    assert pinned_head["VersionId"] == version_id, (
        f"HeadObject of the pinned version returned VersionId of length {len(pinned_head['VersionId'])}"
    )

    def _start(location: dict, name: str):
        return bac.start_browser_session(
            browserIdentifier=_BROWSER,
            name=name,
            sessionTimeoutSeconds=300,
            enterprisePolicies=[{"type": "RECOMMENDED", "location": {"s3": location}}],
        )

    unpinned_name = ctx.unique_name("sim2real-agc-ver-no-")[:100]
    code, message = _error(lambda: _start({"bucket": bucket, "prefix": key}, unpinned_name))
    # The bucket and key this run wrote are masked, so they must appear exactly where named.
    unpinned = (code, message.replace(bucket, "<bucket>").replace(key, "<key>"))
    assert unpinned == (
        "ValidationException",
        "S3 object not found - bucket: <bucket>, key: <key>",
    ), f"a versionless location behind a delete marker was answered {(code, message)!r}"

    pinned_location = {"bucket": bucket, "prefix": key, "versionId": version_id}
    pinned_name = ctx.unique_name("sim2real-agc-ver-ok-")[:100]
    session_id = _start(pinned_location, pinned_name)["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: _end_session(bac, sid))
    session = bac.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    assert session["status"] == "READY", f"pinned-version session status was {session['status']!r}"
    assert session.get("enterprisePolicies") == [
        {"type": "RECOMMENDED", "location": {"s3": pinned_location}}
    ], f"pinned-version session reported policies {session.get('enterprisePolicies')!r}"
    _listed_without(bac, pinned_name, unpinned_name)

    # A new write puts a current version back above the marker; the versionless location that was
    # refused now starts a session too.
    second = s3.put_object(
        Bucket=bucket, Key=key, Body=json.dumps({"TranslateEnabled": False}).encode(),
        ContentType="application/json",
    )
    assert second["VersionId"] != version_id, "a second PutObject reused the first VersionId"
    current_location = {"bucket": bucket, "prefix": key}
    current_id = _start(current_location, ctx.unique_name("sim2real-agc-ver-cur-")[:100])["sessionId"]
    ctx.on_cleanup(lambda sid=current_id: _end_session(bac, sid))
    current = bac.get_browser_session(browserIdentifier=_BROWSER, sessionId=current_id)
    assert current["status"] == "READY", f"versionless session status was {current['status']!r}"
    assert current.get("enterprisePolicies") == [
        {"type": "RECOMMENDED", "location": {"s3": current_location}}
    ], f"versionless session reported policies {current.get('enterprisePolicies')!r}"



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
