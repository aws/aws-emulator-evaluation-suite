"""start-browser-session-recommended-policy-missing-s3-object-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-browser-session-recommended-policy-missing-s3-object-rejected"
GROUP = "enterprise-policy"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "s3"]

_KEY = "session-policies/reading-mode.json"
_SETTINGS = {"BookmarkBarEnabled": True, "TranslateEnabled": False}


def _refused(fn) -> tuple[str, str]:
    """Code and message of the refusal; a call that goes through fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected StartBrowserSession to be refused; it returned {answer!r}")


def _purge(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            gone = [{"Key": entry["Key"]} for entry in page.get("Contents", [])]
            if gone:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": gone})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_browser(control, browser_id: str) -> None:
    try:
        control.delete_browser(browserId=browser_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    give_up = time.monotonic() + 150
    while time.monotonic() < give_up:
        try:
            if control.get_browser(browserId=browser_id)["status"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"browser {browser_id!r} outlived its delete by 150s")


def _halt(dp, browser_id: str, session_id: str) -> None:
    try:
        if dp.get_browser_session(browserIdentifier=browser_id, sessionId=session_id)["status"] != "TERMINATED":
            dp.stop_browser_session(browserIdentifier=browser_id, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _session_names(dp, browser_id: str) -> set:
    found, token = set(), None
    while True:
        page = dp.list_browser_sessions(browserIdentifier=browser_id, **({"nextToken": token} if token else {}))
        found.update(item.get("name") for item in page.get("items", []))
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBrowserSession reads a recommended policy file from S3 at the call: a missing object is
    refused and starts no session, and the identical call starts one once the object exists.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-enterprise-policies.html
    """
    s3 = ctx.client("s3")
    control = ctx.client("bedrock-agentcore-control")
    dp = ctx.client("bedrock-agentcore")

    bucket = ctx.unique_name("sim2real-xsvc-ssp-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _purge(s3, bucket))

    label = "".join(c for c in ctx.unique_name("sim2real_ssp_") if c.isalnum() or c == "_")[:44]
    browser_id = control.create_browser(
        name=label, networkConfiguration={"networkMode": "PUBLIC"}, tags={"sim2real": CHECK})["browserId"]
    ctx.on_cleanup(lambda: _drop_browser(control, browser_id))
    give_up = time.monotonic() + 180
    while (status := control.get_browser(browserId=browser_id)["status"]) == "CREATING":
        if time.monotonic() > give_up:
            raise AssertionError("browser stayed CREATING for 180s")
        time.sleep(2)
    assert status == "READY", f"browser settled at {status!r}"

    policies = [{"type": "RECOMMENDED", "location": {"s3": {"bucket": bucket, "prefix": _KEY}}}]

    def start():
        sid = dp.start_browser_session(
            browserIdentifier=browser_id, name="session-policy", sessionTimeoutSeconds=300,
            enterprisePolicies=policies)["sessionId"]
        ctx.on_cleanup(lambda: _halt(dp, browser_id, sid))
        return sid

    code, message = _refused(start)
    assert code == "ValidationException", f"a session naming a missing policy object got {code!r}"
    # The bucket name sits between the fixed head and tail of the message.
    assert message.startswith("S3 object not found - bucket: ") and message.endswith(f", key: {_KEY}"), (
        f"the missing-object refusal does not read 'S3 object not found - bucket: <bucket>, key: {_KEY}'"
    )
    assert "session-policy" not in _session_names(dp, browser_id), "the refused call left a session listed"

    s3.put_object(Bucket=bucket, Key=_KEY, Body=json.dumps(_SETTINGS).encode(), ContentType="application/json")
    session_id = start()
    session = dp.get_browser_session(browserIdentifier=browser_id, sessionId=session_id)
    assert session["status"] == "READY", f"the session started after the upload is {session['status']!r}"
    assert session.get("enterprisePolicies") == policies, (
        f"the session reports enterprisePolicies {session.get('enterprisePolicies')!r}, expected {policies!r}"
    )
    assert session.get("name") == "session-policy", f"the session is named {session.get('name')!r}"
    assert "session-policy" in _session_names(dp, browser_id), "ListBrowserSessions omits the started session"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
