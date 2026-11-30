"""deploy-access-point-name-held-by-a-stack-rejected-by-s3-control."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-point-name-held-by-a-stack-rejected-by-s3-control"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_DONE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}
_HELD = "Your previous request to create the named accesspoint succeeded and you already own it."


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _template(bucket: str, point: str) -> str:
    """A bucket and one named access point whose NetworkOrigin the stack outputs."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Holder": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketName": bucket,
                        "Tags": [{"Key": "sim2real", "Value": CHECK}],
                    },
                },
                "Gate": {
                    "Type": "AWS::S3::AccessPoint",
                    "Properties": {"Bucket": {"Ref": "Holder"}, "Name": point},
                },
            },
            "Outputs": {"Origin": {"Value": {"Fn::GetAtt": ["Gate", "NetworkOrigin"]}}},
        }
    )


def _refused(fn) -> tuple:
    """(Error.Code, Error.Message) that ``fn`` raises; returning normally is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, but it returned {got!r}")


def _wait_stack(cfn, stack: str, budget_s: float) -> dict:
    """Poll the stack until it reaches a terminal create status and return its description."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if seen["StackStatus"] in _DONE:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {seen['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _drop_point(s3c, account: str, name: str) -> None:
    try:
        s3c.delete_access_point(AccountId=account, Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchAccessPoint":
            raise


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """An access point a stack created holds its name in S3: CreateAccessPoint for that name is
    refused and leaves the stack's point as it was, while a fresh name is created on the bucket.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/creating-access-points.html
    """
    cfn = ctx.client("cloudformation")
    s3c = ctx.client("s3control")

    bucket = ctx.unique_name("sim2real-xsvc-aph-")
    point = ctx.unique_name("sim2real-aph-")
    fresh = ctx.unique_name("sim2real-aph-api-")
    stack = ctx.unique_name("sim2real-xsvc-aph-")

    cfn.create_stack(
        StackName=stack,
        TemplateBody=_template(bucket, point),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack))
    desc = _wait_stack(cfn, stack, max(60.0, _time_left(ctx) - 120))
    assert desc["StackStatus"] == "CREATE_COMPLETE", f"stack ended {desc['StackStatus']!r}"
    outs = {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}
    before = s3c.get_access_point(AccountId=ctx.account, Name=point)
    assert outs.get("Origin") == before["NetworkOrigin"] == "Internet", (
        f"GetAtt NetworkOrigin {outs.get('Origin')!r} vs S3 Control {before['NetworkOrigin']!r}"
    )

    def _clash():
        out = s3c.create_access_point(
            AccountId=ctx.account,
            Name=point,
            Bucket=bucket,
        )
        ctx.on_cleanup(lambda: _drop_point(s3c, ctx.account, point))
        return out

    code, message = _refused(_clash)
    assert code == "AccessPointAlreadyOwnedByYou", f"CreateAccessPoint for a held name: {code!r}"
    assert message == _HELD, f"CreateAccessPoint for a held name said {message!r}"

    after = s3c.get_access_point(AccountId=ctx.account, Name=point)
    assert after["AccessPointArn"] == before["AccessPointArn"], (
        "the refused create replaced the stack's point: its ARN changed"
    )
    assert after["Bucket"] == bucket, f"the stack's point now serves {after['Bucket']!r}"

    s3c.create_access_point(AccountId=ctx.account, Name=fresh, Bucket=bucket)
    ctx.on_cleanup(lambda: _drop_point(s3c, ctx.account, fresh))
    made = s3c.get_access_point(AccountId=ctx.account, Name=fresh)
    assert made["Bucket"] == bucket and made["NetworkOrigin"] == "Internet", (
        f"a fresh name created {made['Bucket']!r} with origin {made['NetworkOrigin']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
