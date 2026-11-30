"""cfn-s3-access-point-two-character-bucket-passes-schema-and-is-rejected-at-create."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-access-point-two-character-bucket-passes-schema-and-is-rejected-at-create"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3", "s3control"]

_SHORT_BUCKET = "ab"
_AT_REST = frozenset({"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"})


def _with_bucket(bucket: str, ap: str) -> str:
    return json.dumps({
        "Resources": {
            "Store": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
            "Entry": {
                "Type": "AWS::S3::AccessPoint",
                "Properties": {"Bucket": {"Ref": "Store"}, "Name": ap},
            },
        },
    })


def _short_bucket(ap: str) -> str:
    return json.dumps({
        "Resources": {
            "Entry": {
                "Type": "AWS::S3::AccessPoint",
                "Properties": {"Bucket": _SHORT_BUCKET, "Name": ap},
            },
        },
    })


def _rest(cfn, stack: str, ceiling_s: float = 300.0) -> str:
    """The stack status once nothing is in progress; raises past the ceiling."""
    cutoff = time.monotonic() + ceiling_s
    while True:
        now = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if now in _AT_REST:
            return now
        if time.monotonic() > cutoff:
            raise AssertionError(f"stack {stack} is still {now!r} after {ceiling_s:.0f}s")
        time.sleep(3)


def _tear(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _validation(cfn, stack: str) -> list[tuple]:
    """(logical id, reason, path) per VALIDATION_ERROR the stack's operation events carry."""
    rows: list[tuple] = []
    query = {"StackName": stack}
    while True:
        page = cfn.describe_events(**query)
        rows.extend(
            (e.get("LogicalResourceId"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
            for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR")
        if not page.get("NextToken"):
            return rows
        query["NextToken"] = page["NextToken"]


def _entry_statuses(cfn, stack: str) -> list[str]:
    """ResourceStatus of each stack event for the Entry access point, oldest first."""
    found: list[str] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack):
        found.extend(e["ResourceStatus"] for e in page["StackEvents"]
                     if e["LogicalResourceId"] == "Entry")
    return found[::-1]


def _failure(fn) -> tuple:
    """(code, message) of the ClientError from ``fn``; if ``fn`` succeeds the check fails."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a successful answer {out!r}")


@tags(
    "axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control",
)
def run(ctx) -> None:
    """A two-character access point Bucket is not stopped by the type's minLength of 3: the create
    reaches S3, fails because no such bucket can exist, and rolls back with no access point left,
    while an access point on a real bucket deploys and reads back through S3 Control.
    """
    cfn = ctx.client("cloudformation")
    s3control = ctx.client("s3control")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-xsvc-apmin-")
    good_ap = ctx.unique_name("sim2real-apmin-ok-")
    good_stack = ctx.unique_name("sim2real-xsvc-apmin-ok-")
    cfn.create_stack(StackName=good_stack, TemplateBody=_with_bucket(bucket, good_ap), Tags=labels)
    ctx.on_cleanup(lambda: _tear(cfn, good_stack))
    status = _rest(cfn, good_stack)
    assert status == "CREATE_COMPLETE", f"the control stack settled as {status!r}"
    ap = s3control.get_access_point(AccountId=ctx.account, Name=good_ap)
    seen = (ap["Name"], ap["Bucket"], ap["NetworkOrigin"])
    assert seen == (good_ap, bucket, "Internet"), (
        f"the control access point reads back as (name, bucket, origin) {seen!r}")

    bad_ap = ctx.unique_name("sim2real-apmin-bad-")
    bad_stack = ctx.unique_name("sim2real-xsvc-apmin-bad-")
    cfn.create_stack(StackName=bad_stack, TemplateBody=_short_bucket(bad_ap), Tags=labels)
    ctx.on_cleanup(lambda: _tear(cfn, bad_stack))
    status = _rest(cfn, bad_stack)
    assert status == "ROLLBACK_COMPLETE", f"the two-character stack settled as {status!r}"
    errors = _validation(cfn, bad_stack)
    assert errors == [], f"the short Bucket was expected to clear stack validation, got {errors!r}"
    history = _entry_statuses(cfn, bad_stack)
    assert history[-2:] == ["CREATE_FAILED", "DELETE_COMPLETE"], (
        f"the access point resource's statuses were {history!r}; expected the create to fail "
        "and the rollback to clean it up")
    listed = cfn.list_stack_resources(StackName=bad_stack)["StackResourceSummaries"]
    summary = [(r["LogicalResourceId"], r["ResourceStatus"], r.get("PhysicalResourceId")) for r in listed]
    assert summary == [("Entry", "DELETE_COMPLETE", None)], (
        f"the rolled-back stack's resources were {summary!r}; expected only Entry, deleted, with no "
        "physical id")
    missing = _failure(lambda: s3control.get_access_point(AccountId=ctx.account, Name=bad_ap))
    assert missing == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"reading the refused access point gave {missing!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
