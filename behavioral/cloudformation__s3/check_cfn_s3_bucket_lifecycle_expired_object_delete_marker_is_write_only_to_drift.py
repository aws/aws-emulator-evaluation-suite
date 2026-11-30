"""cfn-s3-bucket-lifecycle-expired-object-delete-marker-is-write-only-to-drift."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-bucket-lifecycle-expired-object-delete-marker-is-write-only-to-drift"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_RULE_ID = "sweep-markers"


def _body(bucket: str) -> str:
    rule = {
        "Id": _RULE_ID,
        "Status": "Enabled",
        "Prefix": "tmp/",
        "ExpiredObjectDeleteMarker": True,
        "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vault": {
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": bucket, "LifecycleConfiguration": {"Rules": [rule]}},
            },
        },
    })


def _stack_finished(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    limit = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > limit:
            raise AssertionError(f"stack stuck at {status!r} after {budget_s}s")
        time.sleep(2)


def _delete_stack(cfn, stack_id: str):
    def undo() -> None:
        cfn.delete_stack(StackName=stack_id)
        cfn.get_waiter("stack_delete_complete").wait(
            StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    return undo


def _only_rule(s3, bucket: str) -> dict:
    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert [r["ID"] for r in rules] == [_RULE_ID], f"bucket lifecycle rules are {rules!r}"
    return rules[0]


def _put_rule(s3, bucket: str, *, abort_days: int, marker: bool) -> None:
    rule: dict = {
        "ID": _RULE_ID,
        "Status": "Enabled",
        "Filter": {"Prefix": "tmp/"},
        "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": abort_days},
    }
    if marker:
        rule["Expiration"] = {"ExpiredObjectDeleteMarker": True}
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [rule]})


def _drift(cfn, stack_id: str) -> dict:
    return cfn.detect_stack_resource_drift(
        StackName=stack_id, LogicalResourceId="Vault")["StackResourceDrift"]


def _drift_until_modified(cfn, stack_id: str, attempts: int = 8) -> dict:
    """Detect drift until it reads MODIFIED; the resource read may see an S3 write late."""
    delay = 5.0
    for _ in range(attempts):
        drift = _drift(cfn, stack_id)
        if drift["StackResourceDriftStatus"] == "MODIFIED":
            return drift
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)
    raise AssertionError(
        f"drift never read MODIFIED after an out-of-band edit; last "
        f"{drift['StackResourceDriftStatus']!r}, actual rule {drift.get('ActualProperties')!r}")


def _drift_rule(drift: dict, side: str) -> dict:
    """The lifecycle rule as the drift read carries it under ``side`` properties."""
    props = json.loads(drift[side])
    rules = props["LifecycleConfiguration"]["Rules"]
    assert len(rules) == 1, f"{side} carries lifecycle rules {rules!r}"
    return rules[0]


def _settled_rule(s3, bucket: str, want, budget_s: float = 60.0) -> dict:
    """The bucket's rule once ``want(rule)`` holds; lifecycle writes may read back late."""
    limit = time.monotonic() + budget_s
    while True:
        rule = _only_rule(s3, bucket)
        if want(rule):
            return rule
        if time.monotonic() > limit:
            raise AssertionError(f"lifecycle rule never reached the written form: {rule!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A templated lifecycle rule's ExpiredObjectDeleteMarker reaches S3 but is write-only to
    CloudFormation: the resource read omits it, and an out-of-band edit that drops it and moves the
    rule's readable abort days drifts on the days alone.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-edm-")

    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-edm-"),
                                TemplateBody=_body(bucket), Tags=_LABEL)["StackId"]
    ctx.on_cleanup(_delete_stack(cfn, stack_id))
    status = _stack_finished(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"lifecycle stack ended {status!r}"

    applied = _only_rule(s3, bucket)
    assert applied.get("Expiration") == {"ExpiredObjectDeleteMarker": True}, (
        f"S3 should hold the templated marker expiration, has {applied.get('Expiration')!r}")
    assert applied.get("AbortIncompleteMultipartUpload") == {"DaysAfterInitiation": 7}, (
        f"S3 abort rule is {applied.get('AbortIncompleteMultipartUpload')!r}, expected 7 days")

    first = _drift(cfn, stack_id)
    assert first["StackResourceDriftStatus"] == "IN_SYNC", (
        f"freshly deployed bucket reads {first['StackResourceDriftStatus']!r}, expected IN_SYNC")
    read_rule = _drift_rule(first, "ActualProperties")
    assert "ExpiredObjectDeleteMarker" not in read_rule, (
        f"the resource read returned the write-only marker: {read_rule!r}")
    assert read_rule.get("AbortIncompleteMultipartUpload") == {"DaysAfterInitiation": 7}, (
        f"the resource read lost the readable abort rule: {read_rule!r}")

    # One out-of-band write drops the marker and moves the readable abort days together.
    _put_rule(s3, bucket, abort_days=9, marker=False)
    _settled_rule(s3, bucket, lambda r: "Expiration" not in r and r.get(
        "AbortIncompleteMultipartUpload") == {"DaysAfterInitiation": 9})
    moved = _drift_until_modified(cfn, stack_id)
    moved_rule = _drift_rule(moved, "ActualProperties")
    assert "ExpiredObjectDeleteMarker" not in moved_rule, (
        f"the resource read after the edit returned the write-only marker: {moved_rule!r}")
    diffs = sorted((d["PropertyPath"], d["ExpectedValue"], d["ActualValue"], d["DifferenceType"])
                   for d in moved["PropertyDifferences"])
    assert diffs == [(
        "/LifecycleConfiguration/Rules/0/AbortIncompleteMultipartUpload/DaysAfterInitiation",
        "7", "9", "NOT_EQUAL")], f"drift differences were {diffs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
