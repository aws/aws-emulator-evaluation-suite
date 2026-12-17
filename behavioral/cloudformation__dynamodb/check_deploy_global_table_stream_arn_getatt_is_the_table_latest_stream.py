"""deploy-global-table-stream-arn-getatt-is-the-table-latest-stream."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-global-table-stream-arn-getatt-is-the-table-latest-stream"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the template, then run(). ----


def _template(table, region):
    """One on-demand replica in the stack's Region, streaming new and old images."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Ledger": {"Type": "AWS::DynamoDB::GlobalTable", "Properties": {
            "TableName": table,
            "BillingMode": "PAY_PER_REQUEST",
            "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
            "StreamSpecification": {"StreamViewType": "NEW_AND_OLD_IMAGES"},
            "Replicas": [{"Region": region}],
        }}},
        "Outputs": {
            "LedgerRef": {"Value": {"Ref": "Ledger"}},
            "LedgerArn": {"Value": {"Fn::GetAtt": ["Ledger", "Arn"]}},
            "LedgerStream": {"Value": {"Fn::GetAtt": ["Ledger", "StreamArn"]}},
        },
    })


_TABLE_GONE = (
    "ResourceNotFoundException",
    "Requested resource not found: Table: <table> not found",
)


def _expect_table_absent(ddb, table):
    """DescribeTable refuses a deleted table; the run's table name is masked out of the message."""

    def describe():
        try:
            found = ddb.describe_table(TableName=table)["Table"]
        except ClientError as exc:
            err = exc.response["Error"]
            return (err.get("Code"), (err.get("Message") or "").replace(table, "<table>"))
        return None, found.get("TableStatus")

    # A table can still describe as DELETING for a while after its stack reports DELETE_COMPLETE.
    got = until(describe, lambda r: r[0] is not None, timeout_s=300.0)
    assert got == _TABLE_GONE, f"expected {_TABLE_GONE!r}, got {got!r}"


def _stream_policy(partition, account, stream_arn):
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "readOwnStream",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
            "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords"],
            "Resource": stream_arn,
        }],
    }


def _policy_or_none(ddb, arn):
    """GetResourcePolicy's answer, or None while DynamoDB still reports no policy."""
    try:
        return ddb.get_resource_policy(ResourceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PolicyNotFoundException":
            return None
        raise


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation global table's read-only StreamArn, through Fn::GetAtt, is the stream
    DynamoDB reports as the table's latest, and DynamoDB accepts it as a resource-policy target.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-globaltable.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-attach-resource-based-policy.html
    """
    cf = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    stack = ctx.unique_name("sim2real-xsvc-gtstream-")
    table = ctx.unique_name("sim2real-xsvc-gtstream-t-")

    stack_id = create_stack(ctx, cf, stack, _template(table, ctx.region))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    table_arn = f"arn:{partition}:dynamodb:{ctx.region}:{ctx.account}:table/{table}"

    listed = until(lambda: [n for n in paginate(ddb, "list_tables", "TableNames") if n == table],
                   bool)
    assert listed == [out["LedgerRef"]], f"ListTables found {listed!r} for Ref {out['LedgerRef']!r}"
    desc = ddb.describe_table(TableName=table)["Table"]
    assert (out["LedgerArn"], desc["TableArn"]) == (table_arn, table_arn), (
        f"GetAtt Arn {out['LedgerArn']!r}, TableArn {desc['TableArn']!r}, expected {table_arn!r}"
    )
    assert desc.get("StreamSpecification") == {
        "StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"}, (
        f"the table's stream specification reads {desc.get('StreamSpecification')!r}"
    )
    label = desc.get("LatestStreamLabel")
    stream_arn = f"{table_arn}/stream/{label}"
    assert (out["LedgerStream"], desc.get("LatestStreamArn")) == (stream_arn, stream_arn), (
        f"GetAtt StreamArn {out['LedgerStream']!r}, LatestStreamArn "
        f"{desc.get('LatestStreamArn')!r}, expected the table ARN with /stream/{label!r}"
    )

    # The published stream ARN is a target DynamoDB's own policy API accepts and serves back.
    doc = _stream_policy(partition, ctx.account, out["LedgerStream"])
    put = ddb.put_resource_policy(ResourceArn=out["LedgerStream"], Policy=json.dumps(doc))
    got = until(lambda: _policy_or_none(ddb, out["LedgerStream"]),
                lambda r: r is not None and r["RevisionId"] == put["RevisionId"])
    assert json.loads(got["Policy"]) == doc, (
        f"the stream's policy reads {got['Policy']!r}, expected {doc!r}"
    )

    delete_stack(cf, stack_id)
    _expect_table_absent(ddb, table)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
