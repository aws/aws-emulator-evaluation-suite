"""deploy-connect-data-table-attribute-round-trip-update-and-child-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-data-table-attribute-round-trip-update-and-child-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_COLUMN = "postal_code"


def _body(alias, table_name, column_description, with_column=True):
    """An instance and a published data table, plus (optionally) one validated text column."""
    instance_arn = {"Fn::GetAtt": ["Instance", "Arn"]}
    resources = {
        "Instance": {"Type": "AWS::Connect::Instance", "Properties": {
            "IdentityManagementType": "CONNECT_MANAGED",
            "InstanceAlias": alias,
            "Attributes": {"InboundCalls": False, "OutboundCalls": False},
        }},
        "Table": {"Type": "AWS::Connect::DataTable", "Properties": {
            "InstanceArn": instance_arn,
            "Name": table_name,
            "TimeZone": "UTC",
            "ValueLockLevel": "NONE",
            "Status": "PUBLISHED",
            "Description": "service area lookup",
        }},
    }
    outputs = {
        "InstanceId": {"Value": {"Fn::GetAtt": ["Instance", "Id"]}},
        "InstanceArn": {"Value": instance_arn},
        "TableArn": {"Value": {"Fn::GetAtt": ["Table", "Arn"]}},
    }
    if with_column:
        resources["Column"] = {"Type": "AWS::Connect::DataTableAttribute", "Properties": {
            "InstanceArn": instance_arn,
            "DataTableArn": {"Fn::GetAtt": ["Table", "Arn"]},
            "Name": _COLUMN,
            "ValueType": "TEXT",
            "Description": column_description,
            "Validation": {"MinLength": 3, "MaxLength": 10},
        }}
        outputs["ColumnRef"] = {"Value": {"Ref": "Column"}}
        outputs["ColumnId"] = {"Value": {"Fn::GetAtt": ["Column", "AttributeId"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _columns(connect, instance_id, table_id):
    """Every ListDataTableAttributes row of the table, across all pages."""
    return paginate(connect, "list_data_table_attributes", "Attributes",
                    InstanceId=instance_id, DataTableId=table_id)


def _shape(row):
    keys = ("AttributeId", "Name", "ValueType", "Description", "DataTableId", "DataTableArn",
            "Primary", "Validation")
    return {k: row.get(k) for k in keys}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Connect data table column reads back through Connect with its validation.

    A description update keeps its id and validation, dropping it leaves the table without the
    column, which no longer describes, and deleting the stack removes the instance.
    """
    cf = ctx.client("cloudformation")
    connect = ctx.client("connect")
    stack = ctx.unique_name("sim2real-cfndta-")
    alias = ctx.unique_name("sim2real-dta-")
    table_name = ctx.unique_name("sim2real-dta-tbl-")

    stack_id = create_stack(ctx, cf, stack, _body(alias, table_name, "five digit zip"))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    instance_id, table_arn = out["InstanceId"], out["TableArn"]

    tables = until(
        lambda: [t for t in paginate(connect, "list_data_tables", "DataTableSummaryList",
                                     InstanceId=instance_id) if t["Name"] == table_name],
        bool,
    )
    assert [t["Arn"] for t in tables] == [table_arn], (
        f"ListDataTables found {tables!r} for GetAtt Arn {table_arn!r}"
    )
    table_id = tables[0]["Id"]
    assert table_arn == f"{out['InstanceArn']}/data-table/{table_id}", f"table ARN {table_arn!r}"

    rows = until(lambda: _columns(connect, instance_id, table_id), bool)
    assert len(rows) == 1, f"the table lists {len(rows)} columns: {rows!r}"
    column_id = rows[0]["AttributeId"]
    assert out["ColumnId"] == column_id, (
        f"GetAtt AttributeId {out['ColumnId']!r}, listed {column_id!r}"
    )
    want_ref = f"{out['InstanceArn']}|{table_arn}|{column_id}"
    assert out["ColumnRef"] == want_ref, f"Ref {out['ColumnRef']!r}, expected {want_ref!r}"
    want = {
        "AttributeId": column_id, "Name": _COLUMN, "ValueType": "TEXT",
        "Description": "five digit zip", "DataTableId": table_id, "DataTableArn": table_arn,
        "Primary": False, "Validation": {"MinLength": 3, "MaxLength": 10},
    }
    assert _shape(rows[0]) == want, f"listed column {_shape(rows[0])!r}, expected {want!r}"
    described = connect.describe_data_table_attribute(
        InstanceId=instance_id, DataTableId=table_id, AttributeName=_COLUMN)["Attribute"]
    assert _shape(described) == want, f"described column {_shape(described)!r}"

    # A description change updates the column in place under the same id.
    cf.update_stack(StackName=stack_id, TemplateBody=_body(alias, table_name, "zip or zip+4"))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}"
    rows = until(lambda: _columns(connect, instance_id, table_id),
                 lambda r: [c.get("Description") for c in r] == ["zip or zip+4"])
    updated = dict(want, Description="zip or zip+4")
    assert [_shape(c) for c in rows] == [updated], (
        f"after the update the table lists {[_shape(c) for c in rows]!r}, expected {[updated]!r}"
    )

    # Dropping only the column leaves the table answering with no columns.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_body(alias, table_name, "zip or zip+4", with_column=False))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"column-removing update ended {status!r}"
    rows = until(lambda: _columns(connect, instance_id, table_id), lambda r: r == [])
    assert rows == [], f"the dropped column is still listed: {rows!r}"
    expect_error(lambda: connect.describe_data_table_attribute(
        InstanceId=instance_id, DataTableId=table_id, AttributeName=_COLUMN),
        "ResourceNotFoundException", "Attribute not found.")
    table = connect.describe_data_table(InstanceId=instance_id, DataTableId=table_id)["DataTable"]
    assert (table["Id"], table["Name"]) == (table_id, table_name), f"table reads {table!r}"

    delete_stack(cf, stack_id)
    no_instance = ("ResourceNotFoundException", f"Instance {instance_id} not found")
    no_table = ("ResourceNotFoundException", "Instance not found.")
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    expect_error(lambda: connect.describe_instance(InstanceId=instance_id), *no_instance)
    expect_error(lambda: connect.list_data_table_attributes(InstanceId=instance_id,
                                                            DataTableId=table_id), *no_table)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
