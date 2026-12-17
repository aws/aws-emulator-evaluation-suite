"""browser-managed-policy-read-at-create-outlives-its-s3-object."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-managed-policy-read-at-create-outlives-its-s3-object"
GROUP = "enterprise-policy"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "s3"]

_KEY = "chromium/managed/lockdown.json"
_POLICY = {"PasswordManagerEnabled": False, "AutofillAddressEnabled": False}


def _label(ctx, tag: str) -> str:
    return "".join(c for c in ctx.unique_name(f"sim2real_{tag}_") if c.isalnum() or c == "_")[:44]


def _code_and_message(fn) -> tuple[str, str]:
    """The refusal ``fn`` meets; returning normally is reported as a failure."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {outcome!r}")


def _clear_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _await_ready(control, browser_id: str) -> str:
    stop_at = time.monotonic() + 180
    while True:
        status = control.get_browser(browserId=browser_id)["status"]
        if status != "CREATING":
            return status
        if time.monotonic() > stop_at:
            raise AssertionError(f"browser {browser_id!r} still CREATING after 180s")
        time.sleep(2)


def _delete_browser_fully(control, browser_id: str) -> None:
    try:
        control.delete_browser(browserId=browser_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop_at = time.monotonic() + 150
    while time.monotonic() < stop_at:
        try:
            if control.get_browser(browserId=browser_id)["status"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"browser {browser_id!r} was still readable 150s after DeleteBrowser")


def _close_session(dp, browser_id: str, session_id: str) -> None:
    try:
        state = dp.get_browser_session(browserIdentifier=browser_id, sessionId=session_id)["status"]
        if state != "TERMINATED":
            dp.stop_browser_session(browserIdentifier=browser_id, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _object_missing(s3, bucket: str, key: str) -> bool:
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "404":
            return True
        raise
    return False


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A browser's managed policy file is read from S3 when CreateBrowser runs: deleting the object
    afterwards leaves the browser serving sessions, while a new CreateBrowser naming it is refused.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-enterprise-policies.html
    """
    s3 = ctx.client("s3")
    control = ctx.client("bedrock-agentcore-control")
    dp = ctx.client("bedrock-agentcore")

    bucket = ctx.unique_name("sim2real-xsvc-pol-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key=_KEY, Body=json.dumps(_POLICY).encode(), ContentType="application/json")

    policies = [{"type": "MANAGED", "location": {"s3": {"bucket": bucket, "prefix": _KEY}}}]
    browser_id = control.create_browser(
        name=_label(ctx, "polkeep"), networkConfiguration={"networkMode": "PUBLIC"},
        enterprisePolicies=policies, tags={"sim2real": CHECK})["browserId"]
    ctx.on_cleanup(lambda: _delete_browser_fully(control, browser_id))
    assert _await_ready(control, browser_id) == "READY", "the browser with a managed policy did not reach READY"

    s3.delete_object(Bucket=bucket, Key=_KEY)
    assert _object_missing(s3, bucket, _KEY), f"{_KEY!r} still reads back after DeleteObject"

    after = control.get_browser(browserId=browser_id)
    assert after["status"] == "READY", f"deleting the policy object moved the browser to {after['status']!r}"
    assert after["enterprisePolicies"] == policies, (
        f"GetBrowser enterprisePolicies became {after['enterprisePolicies']!r}, expected {policies!r}"
    )

    session_id = dp.start_browser_session(
        browserIdentifier=browser_id, name="after-object-delete", sessionTimeoutSeconds=300)["sessionId"]
    ctx.on_cleanup(lambda: _close_session(dp, browser_id, session_id))
    session = dp.get_browser_session(browserIdentifier=browser_id, sessionId=session_id)
    assert session["status"] == "READY", f"a session started after the object delete is {session['status']!r}"
    assert session.get("enterprisePolicies") == policies, (
        f"the session carries enterprisePolicies {session.get('enterprisePolicies')!r}, expected {policies!r}"
    )
    dp.stop_browser_session(browserIdentifier=browser_id, sessionId=session_id)

    def create_late():
        made = control.create_browser(
            name=_label(ctx, "pollate"), networkConfiguration={"networkMode": "PUBLIC"},
            enterprisePolicies=policies, tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda: _delete_browser_fully(control, made["browserId"]))
        return made

    code, message = _code_and_message(create_late)
    assert code == "ValidationException", f"a CreateBrowser naming the deleted object returned {code!r}"
    # The bucket name sits between the fixed head and tail of the message.
    assert message.startswith("S3 object not found - bucket: ") and message.endswith(f", key: {_KEY}"), (
        f"the deleted-object refusal does not read 'S3 object not found - bucket: <bucket>, key: {_KEY}'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
