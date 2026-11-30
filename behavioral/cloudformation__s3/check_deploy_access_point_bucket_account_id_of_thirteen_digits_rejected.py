"""deploy-access-point-bucket-account-id-of-thirteen-digits-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-point-bucket-account-id-of-thirteen-digits-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _settle(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """The stack's status once it is no longer in progress."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(5)


def _drop_stack(cfn, stack_id: str):
    """A cleanup deleting the stack that raises unless it ends DELETE_COMPLETE."""

    def undo() -> None:
        cfn.delete_stack(StackName=stack_id)
        status = _settle(cfn, stack_id)
        if status != "DELETE_COMPLETE":
            raise AssertionError(f"stack delete ended {status!r}")

    return undo


def _launch(ctx, cfn, name: str, body: dict) -> str:
    stack_id = cfn.create_stack(
        StackName=name,
        TemplateBody=json.dumps(body),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    ctx.on_cleanup(_drop_stack(cfn, stack_id))
    return stack_id


def _access_point_template(bucket: str, point: str, owner: str) -> dict:
    return {
        "Resources": {
            "Point": {
                "Type": "AWS::S3::AccessPoint",
                "Properties": {"Bucket": bucket, "Name": point, "BucketAccountId": owner},
            }
        },
        "Outputs": {"Alias": {"Value": {"Fn::GetAtt": ["Point", "Alias"]}}},
    }


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _delete_object(s3, bucket: str, key: str):
    def undo() -> None:
        s3.delete_object(Bucket=bucket, Key=key)

    return undo


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An AWS::S3::AccessPoint whose BucketAccountId is not exactly twelve digits fails and creates
    no access point, while the same template naming the bucket's real twelve-digit owner serves
    the bucket's objects through the access point alias."""
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-apown-")
    key = "probe/owner.txt"
    payload = f"served-through-{bucket}".encode()

    base_id = _launch(ctx, cfn, ctx.unique_name("sim2real-xsvc-apown-base-"), {
        "Resources": {"Store": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": bucket, "Tags": [{"Key": "sim2real", "Value": bucket}]}}},
    })
    assert _settle(cfn, base_id) == "CREATE_COMPLETE", "the bucket stack did not complete"
    s3.put_object(Bucket=bucket, Key=key, Body=payload)
    ctx.on_cleanup(_delete_object(s3, bucket, key))

    # One digit past the pattern: the owner's own id with a digit appended.
    too_long = ctx.account + "0"
    point = ctx.unique_name("sim2real-apown-")
    bad_id = _launch(ctx, cfn, ctx.unique_name("sim2real-xsvc-apown-bad-"),
                     _access_point_template(bucket, point, too_long))
    status = _settle(cfn, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"a 13-digit BucketAccountId left the stack {status!r}"
    events = cfn.describe_stack_events(StackName=bad_id)["StackEvents"]
    failed = sorted({e["LogicalResourceId"] for e in events
                     if e["ResourceStatus"] == "CREATE_FAILED"})
    assert failed == ["Point"], f"CREATE_FAILED resources were {failed!r}, expected ['Point']"

    point_arn = f"arn:aws:s3:{ctx.region}:{ctx.account}:accesspoint/{point}"
    got = _refusal(lambda: s3.get_object(Bucket=point_arn, Key=key))
    assert got == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"reading through the refused access point answered {got!r}"
    )

    good_id = _launch(ctx, cfn, ctx.unique_name("sim2real-xsvc-apown-good-"),
                      _access_point_template(bucket, point, ctx.account))
    status = _settle(cfn, good_id)
    assert status == "CREATE_COMPLETE", f"a twelve-digit BucketAccountId left the stack {status!r}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=good_id)["Stacks"][0].get("Outputs", [])}
    assert "Alias" in outputs, f"stack outputs were {sorted(outputs)!r}"
    body = s3.get_object(Bucket=outputs["Alias"], Key=key)["Body"].read()
    assert body == payload, f"the access point alias served {body!r}, expected {payload!r}"
    body = s3.get_object(Bucket=point_arn, Key=key)["Body"].read()
    assert body == payload, f"the access point ARN served {body!r}, expected {payload!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
