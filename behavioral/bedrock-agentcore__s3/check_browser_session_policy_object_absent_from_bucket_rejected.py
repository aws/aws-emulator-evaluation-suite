"""browser-session-policy-object-absent-from-bucket-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-policy-object-absent-from-bucket-rejected"
GROUP = "enterprise-policy"
SERVICES = ["bedrock-agentcore", "s3"]

_BROWSER = "aws.browser.v1"  # the AWS-managed default browser; no Browser resource is created
_POLICY = {"BookmarkBarEnabled": True, "TranslateEnabled": False}


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _make_bucket(ctx, s3) -> str:
    """A fresh bucket in the check's Region whose teardown empties it, then deletes it."""
    bucket = ctx.unique_name("sim2real-agc-pol-")[:63].lower()
    params = {"Bucket": bucket}
    # us-east-1 is the one Region CreateBucket takes without a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for item in page.get("Contents", []):
                    s3.delete_object(Bucket=bucket, Key=item["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartBrowserSession reads each enterprise policy file from S3 when called: a key the bucket
    does not hold is refused and starts no session, and once the object is put there the identical
    request starts a session that reports that policy location.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-enterprise-policies.html
    """
    s3 = ctx.client("s3")
    bac = ctx.client("bedrock-agentcore")
    bucket = _make_bucket(ctx, s3)
    body = json.dumps(_POLICY).encode()

    present_key = "policies/present/recommended.json"
    absent_key = "policies/later/recommended.json"
    s3.put_object(Bucket=bucket, Key=present_key, Body=body, ContentType="application/json")

    def _start(key: str, name: str):
        return bac.start_browser_session(
            browserIdentifier=_BROWSER,
            name=name,
            sessionTimeoutSeconds=300,
            enterprisePolicies=[
                {"type": "RECOMMENDED", "location": {"s3": {"bucket": bucket, "prefix": key}}}
            ],
        )

    # Positive control: an object the bucket holds is accepted.
    control_name = ctx.unique_name("sim2real-agc-pol-ok-")[:100]
    control_id = _start(present_key, control_name)["sessionId"]
    ctx.on_cleanup(lambda sid=control_id: _end_session(bac, sid))
    control = bac.get_browser_session(browserIdentifier=_BROWSER, sessionId=control_id)
    assert control["status"] == "READY", f"control session status was {control['status']!r}"
    assert control.get("enterprisePolicies") == [
        {"type": "RECOMMENDED", "location": {"s3": {"bucket": bucket, "prefix": present_key}}}
    ], f"control session reported policies {control.get('enterprisePolicies')!r}"

    # The premise: the second key really is absent from the bucket.
    head_code, _ = _error(lambda: s3.head_object(Bucket=bucket, Key=absent_key))
    assert head_code == "404", f"HeadObject on the unwritten key answered {head_code!r}, not 404"

    refused_name = ctx.unique_name("sim2real-agc-pol-no-")[:100]
    code, message = _error(lambda: _start(absent_key, refused_name))
    # The bucket and key this run named are masked, so they must appear exactly where named.
    got = (code, message.replace(bucket, "<bucket>").replace(absent_key, "<key>"))
    assert got == (
        "ValidationException",
        "S3 object not found - bucket: <bucket>, key: <key>",
    ), f"a policy key absent from the bucket was answered {(code, message)!r}"
    _listed_without(bac, control_name, refused_name)

    # Restore: put the object, and the identical request now starts a session.
    s3.put_object(Bucket=bucket, Key=absent_key, Body=body, ContentType="application/json")
    restored_id = _start(absent_key, refused_name)["sessionId"]
    ctx.on_cleanup(lambda sid=restored_id: _end_session(bac, sid))
    restored = bac.get_browser_session(browserIdentifier=_BROWSER, sessionId=restored_id)
    assert restored["status"] == "READY", f"restored session status was {restored['status']!r}"
    assert restored.get("name") == refused_name, (
        f"restored session is named {restored.get('name')!r}, expected {refused_name!r}"
    )
    assert restored.get("enterprisePolicies") == [
        {"type": "RECOMMENDED", "location": {"s3": {"bucket": bucket, "prefix": absent_key}}}
    ], f"restored session reported policies {restored.get('enterprisePolicies')!r}"
    assert restored_id != control_id, "the restored request returned the control session's id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
