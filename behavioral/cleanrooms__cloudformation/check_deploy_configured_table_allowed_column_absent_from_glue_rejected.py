"""deploy-configured-table-allowed-column-absent-from-glue-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-configured-table-allowed-column-absent-from-glue-rejected"
GROUP = "deploy"
SERVICES = ["cleanrooms", "cloudformation"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # a stack delete can take minutes
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId, waiting out a create or update first; raise unless DELETE_COMPLETE."""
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
    """Poll ``fn()`` every 2 s until ``done(result)`` and return it; past the deadline it fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError; a success past the deadline fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def expect_error(fn, code, message):
    """Assert ``fn()`` raises exactly ``(code, message)``."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by name; a stack that does not exist is nothing to do."""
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
    """CreateStack tagged sim2real=<name>, which CloudFormation propagates to taggable resources.

    The delete is registered before the call, so an accepted stack is removed even if it raises.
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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # DescribeEvents carries early-validation results; DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


_COLUMNS = ("member_key", "spend_band", "region_code")
_ABSENT = "loyalty_tier"
_REJECTED = (
    "The following columns in the allowedColumns list do not exist in the underlying table "
    f"spend_source: [{_ABSENT}]. Review the schema and try again. "
    "(Service: CleanRooms, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _glue_teardown(undo):
    """Run a Glue delete; only EntityNotFoundException means it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return run_undo


def _empty_bucket(s3, bucket):
    """Delete the bucket; a NoSuchBucket answer means it is already gone."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _glue_source(ctx, glue, s3):
    """An S3 prefix, a Glue database and a three-column table over it for the configured table."""
    bucket = ctx.unique_name("sim2real-crcfn-col-src-")
    # S3's us-east-1 takes no LocationConstraint; every other Region requires its own name.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    database = ctx.unique_name("sim2real_crcfn_col_").replace("-", "_")
    table = "spend_source"
    glue.create_database(DatabaseInput={
        "Name": database, "Description": "sim2real configured table source"})
    ctx.on_cleanup(_glue_teardown(lambda: glue.delete_database(Name=database)))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": c, "Type": "string"} for c in _COLUMNS],
            "Location": f"s3://{bucket}/spend/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })
    ctx.on_cleanup(_glue_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name=table)))
    return database, table


def _template(name, database, table, columns):
    props = {
        "Name": name,
        "Description": "sim2real allowed column check",
        "TableReference": {"Glue": {"DatabaseName": database, "TableName": table}},
        "AllowedColumns": list(columns),
        "AnalysisMethod": "DIRECT_QUERY",
        "Tags": [{"Key": "sim2real-configured-table", "Value": name}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Table": {"Type": "AWS::CleanRooms::ConfiguredTable", "Properties": props}},
        "Outputs": {
            "TableRef": {"Value": {"Ref": "Table"}},
            "TableArn": {"Value": {"Fn::GetAtt": ["Table", "Arn"]}},
            "TableId": {"Value": {"Fn::GetAtt": ["Table", "ConfiguredTableIdentifier"]}},
        },
    })


def _listed_ids(cr, name):
    rows = paginate(cr, "list_configured_tables", "configuredTableSummaries")
    return [r["id"] for r in rows if r["name"] == name]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation configured table allowing a column absent from its Glue table rolls back.

    Clean Rooms refuses the extra column and no table is listed, while the same template without
    it deploys a table that deleting its stack removes.
    """
    cf = ctx.client("cloudformation")
    cr = ctx.client("cleanrooms")
    database, table = _glue_source(ctx, ctx.client("glue"), ctx.client("s3"))
    good = ctx.unique_name("sim2real-crcfn-col-good-")
    bad = ctx.unique_name("sim2real-crcfn-col-bad-")

    # Positive control: the same template allowing only columns the Glue table has.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-crcfn-col-goodstack-"),
                           _template(good, database, table, _COLUMNS))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    good_ids = until(lambda: _listed_ids(cr, good), bool)
    control = cr.get_configured_table(configuredTableIdentifier=good_ids[0])["configuredTable"]
    assert sorted(control["allowedColumns"]) == sorted(_COLUMNS), (
        f"control table allows {control['allowedColumns']!r}"
    )
    control_id = control["id"]
    delete_stack(cf, good_id)
    until_raises(lambda: cr.get_configured_table(configuredTableIdentifier=control_id))
    expect_error(lambda: cr.get_configured_table(configuredTableIdentifier=control_id),
                 "ResourceNotFoundException", f"No such table '{control_id}'")
    assert _listed_ids(cr, good) == [], "the control stack's configured table is still listed"

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-crcfn-col-badstack-"),
                          _template(bad, database, table, (*_COLUMNS, _ABSENT)))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Table")
    got = handler_reason(reason, ctx.account, bad, database)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The handler refused the create, so no configured table by that name was ever listed.
    listed = _listed_ids(cr, bad)
    assert listed == [], f"the rolled-back configured table is listed: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
