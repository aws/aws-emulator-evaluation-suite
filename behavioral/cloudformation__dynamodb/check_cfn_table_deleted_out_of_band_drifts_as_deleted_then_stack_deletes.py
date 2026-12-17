"""cfn-table-deleted-out-of-band-drifts-as-deleted-then-stack-deletes."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-table-deleted-out-of-band-drifts-as-deleted-then-stack-deletes"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_STACK_ID = re.compile(r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/[^/]+/[0-9a-f-]{36}$")
_DETECTION_ID = re.compile(r"^[0-9a-f-]{36}$")


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def _expect_table_gone(ddb, table):
    """DescribeTable refuses with ResourceNotFoundException; the message echoes the table name."""
    try:
        found = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
    except ClientError as exc:
        code, msg = exc.response["Error"].get("Code"), exc.response["Error"].get("Message") or ""
        assert code == "ResourceNotFoundException", f"DescribeTable answered {code!r}: {msg!r}"
        assert (msg.startswith("Requested resource not found: Table: ")
                and msg.endswith(" not found")), f"not-found message off template: {msg!r}"
        return
    raise AssertionError(f"the table still reads {found!r}")


def _budget(ctx, own_s, floor_s=30.0, margin_s=30.0):
    """A wait bounded by what is left of the check's own budget, never below ``floor_s``."""
    left = ctx.time_left()
    return own_s if left is None else max(floor_s, min(own_s, left - margin_s))


def _detect(cf, stack_id, timeout_s):
    """Run DetectStackDrift and poll its status until the detection leaves DETECTION_IN_PROGRESS."""
    detection_id = cf.detect_stack_drift(StackName=stack_id)["StackDriftDetectionId"]
    assert _DETECTION_ID.match(detection_id), f"StackDriftDetectionId {detection_id!r}"
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stack_drift_detection_status(StackDriftDetectionId=detection_id)
        if status["DetectionStatus"] != "DETECTION_IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"drift detection still in progress after {timeout_s:.0f}s")
        time.sleep(2)


def _drifts(cf, stack_id):
    """``(logical id, type, drift status)`` of every resource drift row of the stack."""
    rows, token = [], None
    while True:  # the SDK has no paginator for this operation
        page = cf.describe_stack_resource_drifts(
            StackName=stack_id, **({"NextToken": token} if token else {}))
        rows += page["StackResourceDrifts"]
        token = page.get("NextToken")
        if not token:
            break
    return sorted((r["LogicalResourceId"], r["ResourceType"], r["StackResourceDriftStatus"])
                  for r in rows)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A stack's DynamoDB table deleted through DynamoDB makes drift detection report the stack
    DRIFTED with one drifted resource, the table DELETED; the stack still deletes completely.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-stack-drift.html
    """
    cf = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    stack = ctx.unique_name("sim2real-xsvc-cfndel-")
    table = ctx.unique_name("sim2real-xsvc-cfndel-t-")
    template = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Table": {"Type": "AWS::DynamoDB::Table", "Properties": {
            "TableName": table,
            "BillingMode": "PAY_PER_REQUEST",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        }}},
        "Outputs": {"TableRef": {"Value": {"Ref": "Table"}}},
    })

    stack_id = create_stack(ctx, cf, stack, template)
    assert _STACK_ID.match(stack_id), f"StackId has the wrong shape: {stack_id!r}"
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 300.0))
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    described = ddb.describe_table(TableName=table)["Table"]
    assert (described["TableStatus"], described["BillingModeSummary"]["BillingMode"]) == (
        "ACTIVE", "PAY_PER_REQUEST"), f"table reads {described!r}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    assert outputs == {"TableRef": table}, f"stack outputs {outputs!r}"

    # Control: before anything changes, the same detection finds the stack in sync.
    before = _detect(cf, stack_id, _budget(ctx, 180.0))
    got = (before["DetectionStatus"], before["StackDriftStatus"], before["DriftedStackResourceCount"])
    assert got == ("DETECTION_COMPLETE", "IN_SYNC", 0), f"drift before the delete {got!r}"
    assert _drifts(cf, stack_id) == [("Table", "AWS::DynamoDB::Table", "IN_SYNC")], (
        f"resource drifts before the delete {_drifts(cf, stack_id)!r}")

    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table,
        WaiterConfig={"Delay": 2, "MaxAttempts": int(_budget(ctx, 240.0) // 2)})
    _expect_table_gone(ddb, table)

    after = _detect(cf, stack_id, _budget(ctx, 180.0))
    got = (after["DetectionStatus"], after["StackDriftStatus"], after["DriftedStackResourceCount"])
    assert got == ("DETECTION_COMPLETE", "DRIFTED", 1), f"drift after the delete {got!r}"
    assert after["StackId"] == stack_id, "the detection names another stack"
    drifts = _drifts(cf, stack_id)
    assert drifts == [("Table", "AWS::DynamoDB::Table", "DELETED")], (
        f"resource drifts after the delete {drifts!r}")
    info = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["DriftInformation"]
    assert info["StackDriftStatus"] == "DRIFTED", f"stack drift information {info!r}"
    resource = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Table")
    resource_drift = resource["StackResourceDetail"]["DriftInformation"]["StackResourceDriftStatus"]
    assert resource_drift == "DELETED", f"stack resource drift status {resource_drift!r}"

    # The stack whose table is already gone still deletes completely, and the table stays gone.
    delete_stack(cf, stack_id)
    final = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert final == "DELETE_COMPLETE", f"stack after delete {final!r}"
    _expect_table_gone(ddb, table)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
