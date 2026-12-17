"""browser-signing-stays-off-unless-enabled-at-create."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-signing-stays-off-unless-enabled-at-create"
GROUP = "browsers"
SERVICES = ["bedrock-agentcore-control"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, iam, name: str) -> str:
    """A role only the service may assume, for calls from this account; it carries no policy."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_browser(ctx, control, name: str, **extra) -> str:
    """Create a public browser, retrying only while a new role is not yet usable by the service."""
    for attempt in range(8):
        try:
            browser_id = control.create_browser(
                name=name, networkConfiguration={"networkMode": "PUBLIC"},
                tags={"sim2real": CHECK}, **extra,
            )["browserId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda bid=browser_id: _delete_browser(control, bid))
    return browser_id


def _delete_browser(control, browser_id: str) -> None:
    """Delete the browser and wait until it is gone, so its role outlives it."""
    try:
        control.delete_browser(browserId=browser_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            if control.get_browser(browserId=browser_id)["status"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("a browser was still present 120 s after its delete")


def _ready(control, browser_id: str) -> dict:
    deadline = time.monotonic() + 240
    while True:
        browser = control.get_browser(browserId=browser_id)
        if browser["status"] != "CREATING":
            assert browser["status"] == "READY", (
                f"a browser settled on {browser['status']!r}, expected READY"
            )
            return browser
        if time.monotonic() > deadline:
            raise AssertionError("a browser was still CREATING after 240 s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A browser created without browserSigning reads back with no signing configuration (off),
    while one created with browserSigning enabled and an execution role reads back enabled.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-web-bot-auth.html
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    stem = ctx.unique_name("sim2real_bs_").replace("-", "_")
    role_arn = _make_role(ctx, iam, stem.replace("_", "-"))

    plain_id = _create_browser(ctx, control, f"{stem}_plain")
    signed_id = _create_browser(ctx, control, f"{stem}_signed", executionRoleArn=role_arn,
                                browserSigning={"enabled": True})

    plain = _ready(control, plain_id)
    signed = _ready(control, signed_id)

    assert "browserSigning" not in plain, (
        f"a browser created without browserSigning reads signing {plain['browserSigning']!r}, "
        "expected no signing configuration"
    )
    assert signed.get("browserSigning") == {"enabled": True}, (
        f"a browser created with signing enabled reads {signed.get('browserSigning')!r}"
    )
    assert signed.get("executionRoleArn") == role_arn, (
        "the signed browser does not report the execution role it was created with"
    )
    assert "executionRoleArn" not in plain, "the plain browser reports an execution role it never had"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
