"""cfn-s3-bucket-arn-written-in-template-is-ignored-by-getatt."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-bucket-arn-written-in-template-is-ignored-by-getatt"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_DECOY = "arn:aws:s3:::decoy-name"
_DONE = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED")


def _body(bucket: str, arn: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Box": {"Type": "AWS::S3::Bucket",
                              "Properties": {"BucketName": bucket, "Arn": arn}}},
        "Outputs": {"BoxArn": {"Value": {"Fn::GetAtt": ["Box", "Arn"]}}},
    })


def _final_state(cfn, stack: str, budget_s: float = 240.0) -> dict:
    """The stack description once its status is final; raises past ``budget_s``."""
    end = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if desc["StackStatus"] in _DONE:
            return desc
        if time.monotonic() > end:
            raise AssertionError(f"stack status {desc['StackStatus']!r} after {budget_s}s")
        time.sleep(3)


def _drop(cfn, stack: str) -> None:
    try:
        cfn.delete_stack(StackName=stack)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 180})


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket's Arn is set by the service: an Arn the template writes is not applied, Fn::GetAtt
    returns the created bucket's ARN, and drift reports the written value as NOT_EQUAL to it.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-arnro-")
    stack = ctx.unique_name("sim2real-xsvc-arnro-")

    # The written Arn names a bucket that is never created.
    cfn.create_stack(StackName=stack, TemplateBody=_body(bucket, _DECOY),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop(cfn, stack))
    desc = _final_state(cfn, stack)
    assert desc["StackStatus"] == "CREATE_COMPLETE", (
        f"stack writing Arn settled as {desc['StackStatus']!r}, not CREATE_COMPLETE"
    )
    partition = desc["StackId"].split(":")[1]
    real = f"arn:{partition}:s3:::{bucket}"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}
    assert outputs.get("BoxArn") == real, (
        f"GetAtt Arn output was {outputs.get('BoxArn')!r}, expected the created bucket's {real!r}"
    )
    region = s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPHeaders"]["x-amz-bucket-region"]
    assert region == ctx.region, f"the created bucket reports region {region!r}, not {ctx.region!r}"

    drift = cfn.detect_stack_resource_drift(StackName=stack, LogicalResourceId="Box")
    drift = drift["StackResourceDrift"]
    seen = json.loads(drift["ActualProperties"]).get("Arn")
    assert seen == real, f"the drift read reports Arn {seen!r}, expected the created bucket's {real!r}"
    # Arn is read-only, so the template's value stays a standing difference against the bucket.
    found = (drift["StackResourceDriftStatus"], drift.get("PropertyDifferences"))
    want = ("MODIFIED", [{"PropertyPath": "/Arn", "ExpectedValue": _DECOY, "ActualValue": real,
                          "DifferenceType": "NOT_EQUAL"}])
    assert found == want, f"drift on the bucket was {found!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
