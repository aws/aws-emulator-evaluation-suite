"""cfn-s3-bucket-namespace-outside-global-and-account-regional-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-bucket-namespace-outside-global-and-account-regional-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_NS_PATH = "/Resources/Box/Properties/BucketNamespace"


def _body(bucket: str, namespace: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Box": {
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": bucket, "BucketNamespace": namespace},
            },
        },
    })


def _change_set_settled(cfn, cs_arn: str, budget_s: float = 240.0) -> dict:
    limit = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_arn)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > limit:
            raise AssertionError(f"change set stuck at {desc['Status']!r} after {budget_s}s")
        time.sleep(2)


def _stack_settled(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    limit = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > limit:
            raise AssertionError(f"stack stuck at {status!r} after {budget_s}s")
        time.sleep(2)


def _validation_failures(cfn, cs_arn: str) -> list[tuple]:
    """(logical id, validation status, path) of each VALIDATION_ERROR event on the change set."""
    rows: list[tuple] = []
    args = {"ChangeSetName": cs_arn}
    while True:
        page = cfn.describe_events(**args)
        rows.extend((ev.get("LogicalResourceId"), ev.get("ValidationStatus"), ev.get("ValidationPath"))
                    for ev in page["OperationEvents"] if ev.get("EventType") == "VALIDATION_ERROR")
        if not page.get("NextToken"):
            return rows
        args["NextToken"] = page["NextToken"]


def _remove_stack(cfn, stack_id: str):
    def undo() -> None:
        cfn.delete_stack(StackName=stack_id)
        cfn.get_waiter("stack_delete_complete").wait(
            StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    return undo


def _remove_object(s3, bucket: str, key: str):
    def undo() -> None:
        try:
            s3.delete_object(Bucket=bucket, Key=key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return undo


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to fail but returned {out!r}")


def _propose(ctx, cfn, bucket: str, namespace: str) -> tuple[str, dict]:
    made = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-bns-"),
        ChangeSetName=ctx.unique_name("sim2real-xsvc-bns-cs-"), ChangeSetType="CREATE",
        Tags=_LABEL, TemplateBody=_body(bucket, namespace))
    ctx.on_cleanup(_remove_stack(cfn, made["StackId"]))
    return made["StackId"], _change_set_settled(cfn, made["Id"])


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A bucket whose BucketNamespace is outside global and account-regional fails the change
    set's schema validation and creates no bucket; the same template naming global deploys a
    bucket that stores and serves an object.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    good = ctx.unique_name("sim2real-xsvc-bns-ok-")
    good_stack, good_cs = _propose(ctx, cfn, good, "global")
    assert (good_cs["Status"], good_cs["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"namespace global must validate; change set is "
        f"{(good_cs['Status'], good_cs['ExecutionStatus'], good_cs.get('StatusReason'))!r}")
    cfn.execute_change_set(ChangeSetName=good_cs["ChangeSetId"])
    status = _stack_settled(cfn, good_stack)
    assert status == "CREATE_COMPLETE", f"namespace global stack ended {status!r}"
    physical = cfn.describe_stack_resource(
        StackName=good_stack, LogicalResourceId="Box")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == good, f"the stack's bucket is {physical!r}, expected the declared name"
    payload = f"stored in {good}".encode()
    s3.put_object(Bucket=good, Key="probe.txt", Body=payload)
    ctx.on_cleanup(_remove_object(s3, good, "probe.txt"))
    served = s3.get_object(Bucket=good, Key="probe.txt")["Body"].read()
    assert served == payload, f"the deployed bucket served {served!r}, expected {payload!r}"

    bad = ctx.unique_name("sim2real-xsvc-bns-bad-")
    bad_stack, bad_cs = _propose(ctx, cfn, bad, "regional")
    assert (bad_cs["Status"], bad_cs["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"namespace regional must fail the change set; it is "
        f"{(bad_cs['Status'], bad_cs['ExecutionStatus'])!r}")
    failures = _validation_failures(cfn, bad_cs["ChangeSetId"])
    assert failures == [("Box", "FAILED", _NS_PATH)], (
        f"expected one failed validation at {_NS_PATH!r} for Box, got {failures!r}")
    listed = cfn.list_stack_resources(StackName=bad_stack)["StackResourceSummaries"]
    assert listed == [], f"the refused stack lists resources {listed!r}"
    got = _refusal(lambda: s3.head_bucket(Bucket=bad))
    assert got == ("404", "Not Found"), f"a refused namespace still produced a bucket: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
