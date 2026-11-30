"""deploy-bucket-lifecycle-rule-status-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deploy-bucket-lifecycle-rule-status-outside-enum-rejected'
GROUP = 'deploy'
SERVICES = ['cloudformation', 's3']

_RULE_ID = "expire-scratch"
_DAYS = 30
_SETTLED = ("CREATE_COMPLETE", "FAILED")


def _template(bucket: str, status: str) -> str:
    rule = {"Id": _RULE_ID, "Status": status, "ExpirationInDays": _DAYS}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Scratch": {
                "Type": "AWS::S3::Bucket",
                "Properties": {
                    "BucketName": bucket,
                    "LifecycleConfiguration": {"Rules": [rule]},
                },
            },
        },
    })


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete one stack and wait until CloudFormation reports it gone."""
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _settle(cfn, change_set_id: str) -> dict:
    """Poll a change set until it leaves its pending states; raise if it never does."""
    deadline = time.monotonic() + 300
    while True:
        cs = cfn.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] in _SETTLED:
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after 300 s")
        time.sleep(2)


def _propose(ctx, cfn, bucket: str, status: str) -> tuple[str, str]:
    """Open a CREATE change set for a new stack and register the stack's removal."""
    created = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-lcst-"),
        ChangeSetName=ctx.unique_name("sim2real-xsvc-cs-"),
        ChangeSetType="CREATE",
        TemplateBody=_template(bucket, status),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    stack_id = created["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    return stack_id, created["Id"]


def _failed_validations(cfn, change_set_id: str) -> list:
    pages = cfn.get_paginator("describe_events").paginate(ChangeSetName=change_set_id)
    return [
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationFailureMode"),
         e.get("ValidationPath"))
        for page in pages for e in page["OperationEvents"]
        if e.get("ValidationStatus") == "FAILED"
    ]


def _head_error(s3, bucket: str) -> tuple:
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"bucket {bucket!r} exists, but no stack should have made it")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle rule Status of `enabled` is outside the case-sensitive Enabled/Disabled enum:
    the change set fails property validation and no bucket appears, while `Disabled` deploys.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    good_bucket = ctx.unique_name("sim2real-xsvc-lcok-")
    good_stack, good_cs = _propose(ctx, cfn, good_bucket, "Disabled")
    cs = _settle(cfn, good_cs)
    assert (cs["Status"], cs["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"Status Disabled must pass validation, got {cs['Status']!r}/{cs['ExecutionStatus']!r}"
    )
    assert _failed_validations(cfn, good_cs) == [], "a valid Status must raise no failed validation"
    cfn.execute_change_set(ChangeSetName=good_cs)
    cfn.get_waiter("stack_create_complete").wait(
        StackName=good_stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    rules = s3.get_bucket_lifecycle_configuration(Bucket=good_bucket)["Rules"]
    got = [(r.get("ID"), r.get("Status"), r.get("Expiration", {}).get("Days")) for r in rules]
    assert got == [(_RULE_ID, "Disabled", _DAYS)], f"deployed lifecycle rules read back as {got!r}"

    bad_bucket = ctx.unique_name("sim2real-xsvc-lcno-")
    bad_stack, bad_cs = _propose(ctx, cfn, bad_bucket, "enabled")
    cs = _settle(cfn, bad_cs)
    assert (cs["Status"], cs["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"Status 'enabled' must fail the change set, got {cs['Status']!r}/{cs['ExecutionStatus']!r}"
    )
    failures = _failed_validations(cfn, bad_cs)
    want = [("Scratch", "PROPERTY_VALIDATION", "FAIL",
             "/Resources/Scratch/Properties/LifecycleConfiguration/Rules/0/Status")]
    assert failures == want, f"failed validations: expected {want!r}, got {failures!r}"
    status = cfn.describe_stacks(StackName=bad_stack)["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"refused stack must stay in review, got {status!r}"
    got_err = _head_error(s3, bad_bucket)
    assert got_err == ("404", "Not Found"), f"refused bucket lookup: got {got_err!r}"

    _drop_stack(cfn, good_stack)
    got_err = _head_error(s3, good_bucket)
    assert got_err == ("404", "Not Found"), f"bucket after its stack's delete: got {got_err!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
