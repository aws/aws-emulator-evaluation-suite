"""deploy-connect-data-table-round-trip-update-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-data-table-round-trip-update-then-child-and-stack-delete"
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


def expect_error(fn, code, message, undo=None, mask=()):
    """Assert ``fn()`` raises exactly ``(code, message)``, each run id in ``mask`` read as ``<id>``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message")
        for run_id in mask:
            text = text.replace(run_id, "<id>") if isinstance(text, str) else text
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----


def _body(alias, table, description, lock_level, with_table=True):
    """An instance and, unless dropped, one published data table on it."""
    resources = {
        "Center": {
            "Type": "AWS::Connect::Instance",
            "Properties": {
                "IdentityManagementType": "CONNECT_MANAGED",
                "InstanceAlias": alias,
                "Attributes": {"InboundCalls": False, "OutboundCalls": False},
            },
        },
    }
    outputs = {"CenterId": {"Value": {"Fn::GetAtt": ["Center", "Id"]}},
               "CenterArn": {"Value": {"Fn::GetAtt": ["Center", "Arn"]}}}
    if with_table:
        resources["Lookup"] = {
            "Type": "AWS::Connect::DataTable",
            "Properties": {
                "InstanceArn": {"Fn::GetAtt": ["Center", "Arn"]},
                "Name": table,
                "Description": description,
                "TimeZone": "Europe/Berlin",
                "ValueLockLevel": lock_level,
                "Status": "PUBLISHED",
                "Tags": [{"Key": "sim2real-lookup", "Value": table}],
            },
        }
        outputs.update({
            "LookupRef": {"Value": {"Ref": "Lookup"}},
            "LookupArn": {"Value": {"Fn::GetAtt": ["Lookup", "Arn"]}},
            "LookupRegion": {"Value": {"Fn::GetAtt": ["Lookup", "LastModifiedRegion"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _tables_named(connect, instance_id, name):
    """The ARNs ListDataTables reports for ``name`` on the instance, across every page."""
    rows = paginate(connect, "list_data_tables", "DataTableSummaryList", InstanceId=instance_id)
    return [r["Arn"] for r in rows if r["Name"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Connect data table reads back through Connect and updates in place.

    Its ARN, name, description, time zone, lock level, status and tags match DescribeDataTable;
    an update dropping it makes Connect report it gone while the instance answers.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    alias = ctx.unique_name("sim2real-dtab-")
    table = ctx.unique_name("sim2real-lookup-")
    first, second = "rates by region", "rates by region and tier"

    stack_name = ctx.unique_name("sim2real-cfndtab-")
    stack_id = create_stack(ctx, cfn, stack_name, _body(alias, table, first, "DATA_TABLE"))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {[(e['LogicalResourceId'], e.get('ResourceStatusReason')) for e in stack_events(cfn, stack_id) if e.get('ResourceStatusReason')]!r}"
    )
    out = stack_outputs(cfn, stack_id)
    instance_id = out["CenterId"]

    listed = until(lambda: _tables_named(connect, instance_id, table), bool)
    assert listed == [out["LookupArn"]], (
        f"ListDataTables entries for the table {listed!r}, GetAtt Arn {out['LookupArn']!r}"
    )
    table_arn = listed[0]
    table_id = table_arn.rsplit("/", 1)[-1]
    # Ref is the composite primary identifier: the instance ARN, a pipe, the table ARN.
    assert out["LookupRef"] == f"{out['CenterArn']}|{table_arn}", (
        f"Ref {out['LookupRef']!r}, expected the instance ARN and listed ARN {table_arn!r}"
    )

    got = connect.describe_data_table(InstanceId=instance_id, DataTableId=table_id)["DataTable"]
    view = {k: got.get(k) for k in ("Arn", "Id", "Name", "Description", "TimeZone",
                                    "ValueLockLevel", "Status", "LastModifiedRegion")}
    want = {"Arn": table_arn, "Id": table_id, "Name": table, "Description": first,
            "TimeZone": "Europe/Berlin", "ValueLockLevel": "DATA_TABLE", "Status": "PUBLISHED",
            "LastModifiedRegion": ctx.region}
    assert view == want, f"DescribeDataTable read {view!r}, expected {want!r}"
    assert out["LookupRegion"] == ctx.region, f"GetAtt LastModifiedRegion {out['LookupRegion']!r}"
    own_tags = {k: v for k, v in (got.get("Tags") or {}).items() if k.startswith("sim2real")}
    assert own_tags == {"sim2real-lookup": table, "sim2real": stack_name}, (
        f"data table tags {own_tags!r}, expected the template tag and the stack tag"
    )

    # Description and lock level are updatable without replacement: same id, new values.
    cfn.update_stack(StackName=stack_id, TemplateBody=_body(alias, table, second, "VALUE"))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}"
    after = connect.describe_data_table(InstanceId=instance_id, DataTableId=table_id)["DataTable"]
    got = {k: after.get(k) for k in ("Arn", "Description", "ValueLockLevel", "Name")}
    want = {"Arn": table_arn, "Description": second, "ValueLockLevel": "VALUE", "Name": table}
    assert got == want, f"after the update DescribeDataTable read {got!r}, expected {want!r}"

    # Child before parent: an update dropping the table deletes it while the instance answers.
    cfn.update_stack(StackName=stack_id, TemplateBody=_body(alias, table, second, "VALUE",
                                                            with_table=False))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"table-dropping update ended {status!r}"
    until_raises(lambda: connect.describe_data_table(InstanceId=instance_id, DataTableId=table_id))
    table_gone = ("ResourceNotFoundException", "Data table not found.")
    expect_error(lambda: connect.describe_data_table(InstanceId=instance_id, DataTableId=table_id),
                 *table_gone)
    remaining = until(lambda: _tables_named(connect, instance_id, table), lambda r: r == [])
    assert remaining == [], f"ListDataTables still lists the dropped table: {remaining!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    instance_gone = ("ResourceNotFoundException", "Instance <id> not found")
    expect_error(lambda: connect.describe_instance(InstanceId=instance_id), *instance_gone,
                 mask=(instance_id,))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
