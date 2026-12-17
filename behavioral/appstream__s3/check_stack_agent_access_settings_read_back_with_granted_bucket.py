"""stack-agent-access-settings-read-back-with-granted-bucket."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stack-agent-access-settings-read-back-with-granted-bucket"
GROUP = "agent-access"
SERVICES = ["appstream", "s3"]

_ACTIONS = ("COMPUTER_VISION", "COMPUTER_INPUT", "FORWARD_MCP_TOOLS")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the named not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(appstream, stack: str, budget_s: float = 120.0) -> tuple[str, str]:
    """Poll DescribeStacks until the deleted stack is refused; raises at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            left = appstream.describe_stacks(Names=[stack])["Stacks"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still readable {budget_s}s after DeleteStack: {left!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack created with every agent action ENABLED, screenshots and Replay Session going to a
    bucket that lets the service list it, reads back those settings; deleting it leaves nothing.

    Reference: https://docs.aws.amazon.com/appstream2/latest/developerguide/agent-access-session-evidence.html
    """
    appstream = ctx.client("appstream")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-agrb-")
    stack = ctx.unique_name("sim2real-agrs-")
    bucket_arn = f"arn:aws:s3:::{bucket}"

    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AgentEvidenceBucketList",
            "Effect": "Allow",
            "Principal": {"Service": "appstream.amazonaws.com"},
            "Action": "s3:ListBucket",
            "Resource": bucket_arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))

    agent_config = {
        "Settings": [{"AgentAction": a, "Permission": "ENABLED"} for a in _ACTIONS],
        "ScreenResolution": "W_1280xH_720",
        "ScreenImageFormat": "PNG",
        "ScreenshotsUploadEnabled": True,
        "ReplaySessionEnabled": True,
        "S3BucketArn": bucket_arn,
    }
    ctx.on_cleanup(_teardown(lambda: appstream.delete_stack(Name=stack), "ResourceNotFoundException"))
    for attempt in range(8):
        try:
            appstream.create_stack(Name=stack, AgentAccessConfig=agent_config, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # a new bucket policy can take a moment to reach the service that evaluates it
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))

    stacks = appstream.describe_stacks(Names=[stack])["Stacks"]
    assert [s["Name"] for s in stacks] == [stack], f"DescribeStacks returned {[s['Name'] for s in stacks]!r}"
    stored = stacks[0].get("AgentAccessConfig")
    assert stored is not None, f"the stack read back no AgentAccessConfig: {sorted(stacks[0])!r}"
    pairs = sorted((s["AgentAction"], s["Permission"]) for s in stored["Settings"])
    assert pairs == sorted((a, "ENABLED") for a in _ACTIONS), f"stored Settings are {pairs!r}"
    echoed = {k: stored.get(k) for k in ("S3BucketArn", "ScreenshotsUploadEnabled",
                                         "ReplaySessionEnabled", "ScreenResolution", "ScreenImageFormat")}
    assert echoed == {
        "S3BucketArn": bucket_arn, "ScreenshotsUploadEnabled": True, "ReplaySessionEnabled": True,
        "ScreenResolution": "W_1280xH_720", "ScreenImageFormat": "PNG",
    }, f"stored agent access fields are {echoed!r}"

    appstream.delete_stack(Name=stack)
    code, message = _gone(appstream, stack)
    assert code == "ResourceNotFoundException", f"reading the deleted stack gave code {code!r}"
    assert (
        message.startswith(f"The stack {stack} for account ") and message.endswith(" does not exist.")
    ), f"reading the deleted stack gave message {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
