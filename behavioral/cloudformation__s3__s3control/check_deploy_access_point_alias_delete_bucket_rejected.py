"""deploy-access-point-alias-delete-bucket-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deploy-access-point-alias-delete-bucket-rejected'
GROUP = 'deploy'
SERVICES = ['cloudformation', 's3', 's3control']

_KEY = "notes/kept.txt"


def _stack_body(bucket: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Depot": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
            "Hatch": {"Type": "AWS::S3::AccessPoint", "Properties": {"Bucket": {"Ref": "Depot"}}},
        },
        "Outputs": {
            "HatchName": {"Value": {"Ref": "Hatch"}},
            "HatchAlias": {"Value": {"Fn::GetAtt": ["Hatch", "Alias"]}},
        },
    })


def _destroy(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _remove_key(s3, bucket: str):
    def undo() -> None:
        try:
            s3.delete_object(Bucket=bucket, Key=_KEY)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
    return undo


def _refused(fn) -> tuple:
    """(code, message) of the refusal; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused, it returned {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An access point alias stands in for the bucket name on object calls, but DeleteBucket
    through the alias is refused and the bucket and its objects stay.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    bucket = ctx.unique_name("sim2real-xsvc-apdel-")

    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-apdel-"),
        TemplateBody=_stack_body(bucket),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _destroy(cfn, stack_id))
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    alias = out["HatchAlias"]
    point = s3c.get_access_point(AccountId=ctx.account, Name=out["HatchName"])
    assert (point["Bucket"], point["Alias"]) == (bucket, alias), (
        f"access point fronts {point['Bucket']!r}; alias matches output: {point['Alias'] == alias}"
    )

    s3.put_object(Bucket=alias, Key=_KEY, Body=b"kept")
    ctx.on_cleanup(_remove_key(s3, bucket))
    held = s3.get_object(Bucket=alias, Key=_KEY)["Body"].read()
    assert held == b"kept", f"object read back through the alias as {held!r}"

    code, message = _refused(lambda: s3.delete_bucket(Bucket=alias))
    assert code == "MethodNotAllowed", f"DeleteBucket through the alias: code {code!r}"
    assert message == "The specified method is not allowed against this resource.", (
        f"DeleteBucket through the alias: message {message!r}"
    )
    s3.head_bucket(Bucket=bucket)
    still = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert still == b"kept", f"after the refused delete the object reads {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
