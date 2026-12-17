"""browser-session-policy-read-as-caller-bucket-deny-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-policy-read-as-caller-bucket-deny-rejected"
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


def _make_bucket(ctx, s3) -> str:
    """A fresh bucket in the check's Region whose teardown empties it, then deletes it."""
    bucket = ctx.unique_name("sim2real-agc-deny-")[:63].lower()
    params = {"Bucket": bucket}
    # us-east-1 is the one Region CreateBucket takes without a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop() -> None:
        try:
            s3.delete_bucket_policy(Bucket=bucket)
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


def _until(probe, want, *, attempts: int = 10):
    """Call ``probe`` until it returns ``want``, backing off from 1 s; bucket policy changes
    take a moment to apply. Raises naming the last answer."""
    last = None
    for attempt in range(attempts):
        last = probe()
        if last == want:
            return
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"never answered {want!r} after {attempts} reads; last {last!r}")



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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartBrowserSession reads enterprise policy files from S3 as its caller: a bucket policy
    denying the caller s3:GetObject on the file refuses the session and starts none, and removing
    the deny lets the identical request start one.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-enterprise-policies.html
    """
    s3 = ctx.client("s3")
    bac = ctx.client("bedrock-agentcore")
    caller_id = ctx.client("sts").get_caller_identity()["UserId"]
    bucket = _make_bucket(ctx, s3)
    key = "policies/guarded/recommended.json"
    s3.put_object(Bucket=bucket, Key=key, Body=json.dumps({"BookmarkBarEnabled": True}).encode(),
                  ContentType="application/json")
    location = {"bucket": bucket, "prefix": key}

    def _start(name: str):
        return bac.start_browser_session(
            browserIdentifier=_BROWSER,
            name=name,
            sessionTimeoutSeconds=300,
            enterprisePolicies=[{"type": "RECOMMENDED", "location": {"s3": location}}],
        )

    def _caller_read() -> str:
        try:
            s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        return "read"

    # Positive control: with no bucket policy the caller's own permissions suffice.
    control_name = ctx.unique_name("sim2real-agc-deny-ok-")[:100]
    control_id = _start(control_name)["sessionId"]
    ctx.on_cleanup(lambda sid=control_id: _end_session(bac, sid))
    control = bac.get_browser_session(browserIdentifier=_BROWSER, sessionId=control_id)
    assert control["status"] == "READY", f"control session status was {control['status']!r}"

    # Break exactly one thing: deny this caller GetObject on the one policy file.
    deny = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyCallerPolicyRead",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/{key}",
            "Condition": {"StringEquals": {"aws:userid": caller_id}},
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(deny))
    _until(_caller_read, "AccessDenied")

    refused_name = ctx.unique_name("sim2real-agc-deny-no-")[:100]
    code, message = _error(lambda: _start(refused_name))
    # The bucket and key this run wrote are masked; the advice sentence after them is not graded.
    masked = message.replace(bucket, "<bucket>").replace(key, "<key>")
    got = (code, masked.partition(". ")[0])
    assert got == (
        "ValidationException",
        "Access denied to S3 object - bucket: <bucket>, key: <key>",
    ), f"a policy file the caller may not read was answered {(code, message)!r}"
    _listed_without(bac, control_name, refused_name)

    # Restore: drop the deny, and the identical request starts a session again.
    s3.delete_bucket_policy(Bucket=bucket)
    _until(_caller_read, "read")
    restored_name = ctx.unique_name("sim2real-agc-deny-back-")[:100]
    restored_id = _start(restored_name)["sessionId"]
    ctx.on_cleanup(lambda sid=restored_id: _end_session(bac, sid))
    restored = bac.get_browser_session(browserIdentifier=_BROWSER, sessionId=restored_id)
    assert restored["status"] == "READY", f"restored session status was {restored['status']!r}"
    assert restored.get("enterprisePolicies") == [
        {"type": "RECOMMENDED", "location": {"s3": location}}
    ], f"restored session reported policies {restored.get('enterprisePolicies')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
