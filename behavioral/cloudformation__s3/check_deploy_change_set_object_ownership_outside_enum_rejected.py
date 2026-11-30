"""deploy-change-set-object-ownership-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-change-set-object-ownership-outside-enum-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_OWNERSHIP_PATH = "/Resources/Store/Properties/OwnershipControls/Rules/0/ObjectOwnership"


def _bucket_template(bucket: str, ownership: str) -> str:
    rule = {"ObjectOwnership": ownership}
    store = {
        "Type": "AWS::S3::Bucket",
        "Properties": {
            "BucketName": bucket,
            "OwnershipControls": {"Rules": [rule]},
            "Tags": _STACK_TAGS,
        },
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"Store": store}})


def _settled_change_set(cfn, cs_id: str, budget_s: float = 240.0) -> dict:
    """DescribeChangeSet once the change set has left its pending states."""
    stop = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_id)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"change set stuck at {desc['Status']!r} after {budget_s}s")
        time.sleep(3)


def _settled_stack(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    """The stack status once it stops being *_IN_PROGRESS."""
    stop = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack stuck at {status!r} after {budget_s}s")
        time.sleep(3)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack; anything but DELETE_COMPLETE raises."""
    cfn.delete_stack(StackName=stack_id)
    final = _settled_stack(cfn, stack_id, budget_s=420.0)
    if final != "DELETE_COMPLETE":
        raise RuntimeError(f"stack {stack_id} finished as {final!r}")


def _validation_rows(cfn, cs_id: str) -> list[tuple]:
    rows: list[tuple] = []
    kwargs = {"ChangeSetName": cs_id}
    while True:
        page = cfn.describe_events(**kwargs)
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                rows.append((ev.get("LogicalResourceId"), ev.get("ResourceType"),
                             ev.get("ValidationStatus"), ev.get("ValidationFailureMode"),
                             ev.get("ValidationPath")))
        if not page.get("NextToken"):
            return rows
        kwargs["NextToken"] = page["NextToken"]


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError fn raises; success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ObjectOwnership value outside ObjectWriter/BucketOwnerPreferred/BucketOwnerEnforced fails
    the change set's property validation at that path and leaves no bucket, while the same template
    with BucketOwnerPreferred executes and the bucket reports that ownership rule.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    # Twin control: the legal neighbour validates, executes and lands on the bucket.
    ok_bucket = ctx.unique_name("sim2real-xsvc-own-ok-")
    ok = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-own-ok-"),
        ChangeSetName=ctx.unique_name("own-ok-"),
        ChangeSetType="CREATE",
        TemplateBody=_bucket_template(ok_bucket, "BucketOwnerPreferred"),
        Tags=_STACK_TAGS,
    )
    ok_stack = ok["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, ok_stack))
    ok_desc = _settled_change_set(cfn, ok["Id"])
    assert (ok_desc["Status"], ok_desc["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"BucketOwnerPreferred change set ended {ok_desc['Status']!r}/{ok_desc['ExecutionStatus']!r}"
    )
    assert _validation_rows(cfn, ok["Id"]) == [], "a valid ownership value raised validation errors"
    cfn.execute_change_set(ChangeSetName=ok["Id"])
    landed = _settled_stack(cfn, ok_stack)
    assert landed == "CREATE_COMPLETE", f"control stack ended {landed!r}"
    rules = s3.get_bucket_ownership_controls(Bucket=ok_bucket)["OwnershipControls"]["Rules"]
    assert rules == [{"ObjectOwnership": "BucketOwnerPreferred"}], (
        f"control bucket ownership rules read back as {rules!r}"
    )

    # The one broken thing: an ownership value no enum member spells.
    bad_bucket = ctx.unique_name("sim2real-xsvc-own-bad-")
    bad = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-own-bad-"),
        ChangeSetName=ctx.unique_name("own-bad-"),
        ChangeSetType="CREATE",
        TemplateBody=_bucket_template(bad_bucket, "BucketOwnerOnly"),
        Tags=_STACK_TAGS,
    )
    bad_stack = bad["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, bad_stack))
    bad_desc = _settled_change_set(cfn, bad["Id"])
    assert (bad_desc["Status"], bad_desc["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"out-of-enum ownership change set ended {bad_desc['Status']!r}/{bad_desc['ExecutionStatus']!r}"
    )
    rows = _validation_rows(cfn, bad["Id"])
    want = [("Store", "AWS::S3::Bucket", "FAILED", "FAIL", _OWNERSHIP_PATH)]
    assert rows == want, f"validation errors were {rows!r}, expected {want!r}"

    status = cfn.describe_stacks(StackName=bad_stack)["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"refused stack moved to {status!r}"
    resources = cfn.list_stack_resources(StackName=bad_stack)["StackResourceSummaries"]
    assert resources == [], f"refused stack holds {len(resources)} resource(s)"
    absent = _refusal(lambda: s3.head_bucket(Bucket=bad_bucket))
    assert absent == ("404", "Not Found"), f"refused bucket name answered {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
