"""deploy-bucket-abac-status-lowercase-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-bucket-abac-status-lowercase-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LOGICAL = "AbacBucket"
_CS_DONE = ("CREATE_COMPLETE", "FAILED")
_STACK_DONE = ("CREATE_COMPLETE", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "CREATE_FAILED")


def _body(bucket: str, abac: str) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                _LOGICAL: {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {"BucketName": bucket, "AbacStatus": abac},
                }
            },
        }
    )


def _settle_change_set(cfn, cs_id: str, budget_s: float = 240.0) -> dict:
    """Describe the change set until it is CREATE_COMPLETE or FAILED."""
    end = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < end:
        seen = cfn.describe_change_set(ChangeSetName=cs_id)
        if seen["Status"] in _CS_DONE:
            return seen
        time.sleep(3)
    raise AssertionError(f"change set never settled in {budget_s}s; last status {seen and seen['Status']!r}")


def _settle_stack(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    """Describe the stack until its create has finished one way or the other."""
    end = time.monotonic() + budget_s
    status = None
    while time.monotonic() < end:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _STACK_DONE:
            return status
        time.sleep(3)
    raise AssertionError(f"stack create never finished in {budget_s}s; last status {status!r}")


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; anything else raises."""
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 200}
    )


def _failed_validations(cfn, cs_id: str) -> list[tuple]:
    """(logical id, path, reason) of each failed validation event the change set raised."""
    found: list[tuple] = []
    args = {"ChangeSetName": cs_id}
    while True:
        page = cfn.describe_events(**args)
        for ev in page["OperationEvents"]:
            if ev.get("ValidationStatus") == "FAILED" or ev.get("EventType") == "VALIDATION_ERROR":
                found.append(
                    (ev.get("LogicalResourceId"), ev.get("ValidationPath"), ev.get("ValidationStatusReason"))
                )
        if not page.get("NextToken"):
            return found
        args["NextToken"] = page["NextToken"]


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError fn raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AbacStatus is a case-sensitive closed enum: `Enabled` deploys and S3 reports ABAC on, while
    `enabled` fails pre-deployment validation at its property path and no bucket is created.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    marks = [{"Key": "sim2real", "Value": CHECK}]

    # Control: the documented spelling deploys and the bucket reports ABAC enabled.
    ok_bucket = ctx.unique_name("sim2real-xsvc-abac-ok-")
    ok_cs = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-abac-ok-"),
        ChangeSetName="sim2real-ok",
        ChangeSetType="CREATE",
        TemplateBody=_body(ok_bucket, "Enabled"),
        Tags=marks,
    )
    ctx.on_cleanup(lambda sid=ok_cs["StackId"]: _drop_stack(cfn, sid))
    desc = _settle_change_set(cfn, ok_cs["Id"])
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"control change set should clear validation, got {desc['Status']!r}: {desc.get('StatusReason')!r}"
    )
    cfn.execute_change_set(ChangeSetName=ok_cs["Id"])
    status = _settle_stack(cfn, ok_cs["StackId"])
    assert status == "CREATE_COMPLETE", f"control stack should create, got {status!r}"
    abac = s3.get_bucket_abac(Bucket=ok_bucket).get("AbacStatus")
    assert abac == {"Status": "Enabled"}, f"control bucket ABAC read back {abac!r}, expected Enabled"

    # Refusal: the same template with the value in lower case.
    bad_bucket = ctx.unique_name("sim2real-xsvc-abac-bad-")
    bad_cs = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-abac-bad-"),
        ChangeSetName="sim2real-bad",
        ChangeSetType="CREATE",
        TemplateBody=_body(bad_bucket, "enabled"),
        Tags=marks,
    )
    ctx.on_cleanup(lambda sid=bad_cs["StackId"]: _drop_stack(cfn, sid))
    desc = _settle_change_set(cfn, bad_cs["Id"])
    assert (desc["Status"], desc["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"a lower-case AbacStatus should fail the change set, got "
        f"{(desc['Status'], desc['ExecutionStatus'])!r}"
    )
    failures = _failed_validations(cfn, bad_cs["Id"])
    expected = [
        (
            _LOGICAL,
            f"/Resources/{_LOGICAL}/Properties/AbacStatus",
            "enabled is not a valid enum value. Supported values: [Enabled, Disabled]",
        )
    ]
    assert failures == expected, f"validation failures: expected {expected!r}, got {failures!r}"
    stack = cfn.describe_stacks(StackName=bad_cs["StackId"])["Stacks"][0]["StackStatus"]
    assert stack == "REVIEW_IN_PROGRESS", f"a refused change set leaves the stack unexecuted, got {stack!r}"
    got = _refusal(lambda: s3.head_bucket(Bucket=bad_bucket))
    assert got == ("404", "Not Found"), f"the refused bucket must not exist; head_bucket gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
