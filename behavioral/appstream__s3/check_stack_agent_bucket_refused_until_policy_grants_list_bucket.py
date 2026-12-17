"""stack-agent-bucket-refused-until-policy-grants-list-bucket."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stack-agent-bucket-refused-until-policy-grants-list-bucket"
GROUP = "agent-access"
SERVICES = ["appstream", "s3"]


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_stack(appstream, stack: str, budget_s: float = 120.0) -> None:
    """Delete the stack and wait until DescribeStacks no longer finds it."""
    appstream.delete_stack(Name=stack)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            appstream.describe_stacks(Names=[stack])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still readable {budget_s}s after DeleteStack")
        time.sleep(2)


def _list_grant(bucket: str, account: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "StackAgentBucketCheck",
            "Effect": "Allow",
            "Principal": {"Service": "appstream.amazonaws.com"},
            "Action": "s3:ListBucket",
            "Resource": f"arn:aws:s3:::{bucket}",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack with agent screenshot uploads refuses a bucket whose policy does not let the
    service list it, creates nothing, and accepts the identical request once the bucket grants it.

    Reference: https://docs.aws.amazon.com/appstream2/latest/developerguide/agent-access-session-evidence.html
    """
    appstream = ctx.client("appstream")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-agbkt-")
    stack = ctx.unique_name("sim2real-agstk-")

    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    agent_config = {
        "Settings": [{"AgentAction": "COMPUTER_VISION", "Permission": "ENABLED"}],
        "ScreenResolution": "W_1280xH_720",
        "ScreenImageFormat": "JPEG",
        "ScreenshotsUploadEnabled": True,
        "S3BucketArn": f"arn:aws:s3:::{bucket}",
    }

    def create_stack():
        return appstream.create_stack(
            Name=stack, AgentAccessConfig=agent_config, Tags={"sim2real": CHECK}
        )

    ctx.on_cleanup(_teardown(lambda: _delete_stack(appstream, stack), "ResourceNotFoundException"))
    code, message = _refusal(create_stack)
    assert code == "InvalidParameterValueException", (
        f"a bucket with no policy for the service gave code {code!r}"
    )
    assert message.startswith("Your AWS account does not own the S3 bucket '") and message.endswith(
        "' or the WorkSpaces Applications service does not have s3:ListBucket permission to access "
        "this bucket. For more details, please refer "
        "https://docs.aws.amazon.com/appstream2/latest/developerguide/store-s3-bucket.html"
    ) and f"'{bucket}'" in message, f"a bucket with no policy for the service gave {message!r}"

    code, message = _refusal(lambda: appstream.describe_stacks(Names=[stack]))
    assert code == "ResourceNotFoundException", (
        f"the refused CreateStack left something readable: DescribeStacks gave code {code!r}"
    )
    assert (
        message.startswith(f"The stack {stack} for account ") and message.endswith(" does not exist.")
    ), f"DescribeStacks of the never-created stack gave message {message!r}"

    s3.put_bucket_policy(Bucket=bucket, Policy=_list_grant(bucket, ctx.account))

    created = None
    for attempt in range(8):
        try:
            created = create_stack()["Stack"]
            break
        except ClientError as exc:
            # a new bucket policy can take a moment to reach the service that evaluates it
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    assert created is not None and created["Name"] == stack, f"CreateStack returned {created!r}"

    read = appstream.describe_stacks(Names=[stack])["Stacks"]
    assert len(read) == 1, f"DescribeStacks returned {len(read)} stacks for one name"
    stored = read[0].get("AgentAccessConfig") or {}
    assert stored.get("S3BucketArn") == f"arn:aws:s3:::{bucket}", (
        f"stored S3BucketArn is {stored.get('S3BucketArn')!r}, expected the granted bucket"
    )
    assert stored.get("ScreenshotsUploadEnabled") is True, (
        f"stored ScreenshotsUploadEnabled is {stored.get('ScreenshotsUploadEnabled')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
