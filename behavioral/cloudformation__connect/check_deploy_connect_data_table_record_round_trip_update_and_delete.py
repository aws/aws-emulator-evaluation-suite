"""deploy-connect-data-table-record-round-trip-update-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-data-table-record-round-trip-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

# ---- CloudFormation and Connect helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def masked_error(fn, *run_values):
    """``(code, message)`` of the ClientError ``fn()`` raises, each run value read as ``<id>``.

    A call that succeeds fails here, so a refusal is never read from a success.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value in sorted(run_values, key=len, reverse=True):
            text = text.replace(value, "<id>")
        return exc.response["Error"].get("Code"), text
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def assert_uuid(label, value):
    """Fail unless ``value`` is a lowercase UUID; the message gives its shape, never the value."""
    shape = re.sub(r"[0-9A-Za-z]", "x", value or "")
    assert _UUID.match(value or ""), f"{label} is not a UUID: shape {shape!r} ({len(value or '')} chars)"


# ---- Check-specific: the template, then run(). ----


def _template(alias, table_name, sku, price, with_record=True):
    resources = {
        "Center": {
            "Type": "AWS::Connect::Instance",
            "Properties": {
                "IdentityManagementType": "CONNECT_MANAGED",
                "InstanceAlias": alias,
                "Attributes": {"InboundCalls": False, "OutboundCalls": False},
            },
        },
        "PriceList": {
            "Type": "AWS::Connect::DataTable",
            "Properties": {
                "InstanceArn": {"Fn::GetAtt": ["Center", "Arn"]},
                "Name": table_name,
                "Description": "Unit prices keyed by stock code",
                "TimeZone": "UTC",
                "ValueLockLevel": "NONE",
                "Status": "PUBLISHED",
            },
        },
        "SkuColumn": {
            "Type": "AWS::Connect::DataTableAttribute",
            "Properties": {
                "InstanceArn": {"Fn::GetAtt": ["Center", "Arn"]},
                "DataTableArn": {"Fn::GetAtt": ["PriceList", "Arn"]},
                "Name": "stock_code",
                "ValueType": "TEXT",
                "Primary": True,
            },
        },
        "PriceColumn": {
            "Type": "AWS::Connect::DataTableAttribute",
            "Properties": {
                "InstanceArn": {"Fn::GetAtt": ["Center", "Arn"]},
                "DataTableArn": {"Fn::GetAtt": ["PriceList", "Arn"]},
                "Name": "unit_price",
                "ValueType": "NUMBER",
                "Primary": False,
            },
        },
    }
    outputs = {
        "CenterArn": {"Value": {"Fn::GetAtt": ["Center", "Arn"]}},
        "TableArn": {"Value": {"Fn::GetAtt": ["PriceList", "Arn"]}},
        "SkuId": {"Value": {"Fn::GetAtt": ["SkuColumn", "AttributeId"]}},
        "PriceId": {"Value": {"Fn::GetAtt": ["PriceColumn", "AttributeId"]}},
    }
    if with_record:
        resources["PriceRow"] = {
            "Type": "AWS::Connect::DataTableRecord",
            "Properties": {
                "InstanceArn": {"Fn::GetAtt": ["Center", "Arn"]},
                "DataTableArn": {"Fn::GetAtt": ["PriceList", "Arn"]},
                "DataTableRecord": {
                    "PrimaryValues": [{"AttributeId": {"Fn::GetAtt": ["SkuColumn", "AttributeId"]},
                                       "AttributeValue": sku}],
                    "Values": [{"AttributeId": {"Fn::GetAtt": ["PriceColumn", "AttributeId"]},
                                "AttributeValue": price}],
                },
            },
        }
        outputs["RowId"] = {"Value": {"Fn::GetAtt": ["PriceRow", "RecordId"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _values(connect, instance_id, table_arn):
    """Every value row of the table as ``(RecordId, AttributeName, Value, primary values)``."""
    rows = paginate(connect, "list_data_table_values", "Values",
                    InstanceId=instance_id, DataTableId=table_arn)
    return sorted(
        (r.get("RecordId"), r["AttributeName"], r["Value"],
         sorted((p["AttributeName"], p["Value"]) for p in r["PrimaryValues"]))
        for r in rows
    )


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation data table record is the row Connect lists under its primary value.

    The RecordId GetAtt keys the listed value; an update rewrites the value under the same record,
    a stack update dropping the record removes its row while the table answers, and delete ends it.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    alias = ctx.unique_name("sim2real-dtx-")
    stack = ctx.unique_name("sim2real-cfndt-")
    table_name = ctx.unique_name("sim2real-prices-")
    sku = "SKU-4471"

    stack_id = create_stack(ctx, cfn, stack, _template(alias, table_name, sku, "42"))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    instance_id = out["CenterArn"].rsplit("/", 1)[1]
    assert_uuid("instance id in the CenterArn GetAtt", instance_id)
    table_arn = out["TableArn"]

    # The table and both columns as Connect lists them, by the templated names.
    tables = [t for t in paginate(connect, "list_data_tables", "DataTableSummaryList",
                                  InstanceId=instance_id) if t["Name"] == table_name]
    assert [t["Arn"] for t in tables] == [table_arn], f"ListDataTables {tables!r} vs {table_arn!r}"
    table = connect.describe_data_table(InstanceId=instance_id, DataTableId=table_arn)["DataTable"]
    got = {k: table.get(k) for k in ("Name", "Description", "TimeZone", "ValueLockLevel",
                                     "Status", "Tags")}
    want_table = {"Name": table_name, "Description": "Unit prices keyed by stock code",
                  "TimeZone": "UTC", "ValueLockLevel": "NONE", "Status": "PUBLISHED",
                  "Tags": {"aws:cloudformation:stack-name": stack,
                           "aws:cloudformation:stack-id": stack_id,
                           "aws:cloudformation:logical-id": "PriceList", "sim2real": stack}}
    assert got == want_table, f"DescribeDataTable {got!r}, expected {want_table!r}"
    columns = sorted(
        (a["Name"], a["AttributeId"], a["ValueType"], a["Primary"])
        for a in paginate(connect, "list_data_table_attributes", "Attributes",
                          InstanceId=instance_id, DataTableId=table_arn)
    )
    assert_uuid("stock_code AttributeId GetAtt", out["SkuId"])
    assert_uuid("unit_price AttributeId GetAtt", out["PriceId"])
    assert out["SkuId"] != out["PriceId"], "both columns share one AttributeId"
    want_columns = [("stock_code", out["SkuId"], "TEXT", True),
                    ("unit_price", out["PriceId"], "NUMBER", False)]
    assert columns == want_columns, f"ListDataTableAttributes {columns!r}"

    # The record: the price row under the stock code, keyed by the RecordId GetAtt.
    record_id = out["RowId"]
    assert_uuid("RecordId GetAtt", record_id)
    rows = until(lambda: _values(connect, instance_id, table_arn), bool)
    want = [(record_id, "unit_price", "42", [("stock_code", sku)])]
    assert rows == want, f"ListDataTableValues {rows!r}, expected {want!r}"
    primaries = paginate(connect, "list_data_table_primary_values", "PrimaryValuesList",
                         InstanceId=instance_id, DataTableId=table_arn)
    got_primaries = [(p["RecordId"], [(v["AttributeName"], v["Value"]) for v in p["PrimaryValues"]])
                     for p in primaries]
    assert got_primaries == [(record_id, [("stock_code", sku)])], (
        f"ListDataTablePrimaryValues {got_primaries!r}"
    )

    # The value updates in place: the same record now carries the new price.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(alias, table_name, sku, "57"))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"price update ended {status!r}"
    assert stack_outputs(cfn, stack_id)["RowId"] == record_id, "price update replaced the record"
    want = [(record_id, "unit_price", "57", [("stock_code", sku)])]
    rows = until(lambda: _values(connect, instance_id, table_arn), lambda r: r == want)
    assert rows == want, f"after update ListDataTableValues {rows!r}"

    # Child before parent: dropping only the record removes its row while the table still answers.
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_template(alias, table_name, sku, "57", with_record=False))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"record-removing update ended {status!r}"
    rows = until(lambda: _values(connect, instance_id, table_arn), lambda r: r == [])
    assert rows == [], f"after dropping the record the table lists {rows!r}"
    table = connect.describe_data_table(InstanceId=instance_id, DataTableId=table_arn)["DataTable"]
    assert (table["Name"], table["Arn"]) == (table_name, table_arn), f"table after drop {table!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    got = masked_error(lambda: connect.describe_instance(InstanceId=instance_id), instance_id)
    assert got == ("ResourceNotFoundException", "Instance <id> not found"), (
        f"DescribeInstance after the stack delete answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
