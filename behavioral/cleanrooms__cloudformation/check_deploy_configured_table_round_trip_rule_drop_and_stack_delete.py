"""deploy-configured-table-round-trip-rule-drop-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-configured-table-round-trip-rule-drop-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cleanrooms", "cloudformation"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # a stack delete can take minutes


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


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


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


_COLUMNS = ("member_key", "spend_band", "region_code")
_RULE = {"joinColumns": ["member_key"], "listColumns": ["spend_band"]}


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
    bucket = ctx.unique_name("sim2real-crcfn-rt-src-")
    # S3's us-east-1 takes no LocationConstraint; every other Region requires its own name.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    database = ctx.unique_name("sim2real_crcfn_rt_").replace("-", "_")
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


def _template(name, database, table, description, with_rule=True):
    props = {
        "Name": name,
        "Description": description,
        "TableReference": {"Glue": {"DatabaseName": database, "TableName": table}},
        "AllowedColumns": list(_COLUMNS),
        "AnalysisMethod": "DIRECT_QUERY",
        "Tags": [{"Key": "sim2real-configured-table", "Value": name}],
    }
    if with_rule:
        props["AnalysisRules"] = [{"Type": "LIST", "Policy": {"V1": {"List": {
            "JoinColumns": _RULE["joinColumns"], "ListColumns": _RULE["listColumns"]}}}}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Table": {"Type": "AWS::CleanRooms::ConfiguredTable", "Properties": props}},
        "Outputs": {
            "TableRef": {"Value": {"Ref": "Table"}},
            "TableArn": {"Value": {"Fn::GetAtt": ["Table", "Arn"]}},
            "TableId": {"Value": {"Fn::GetAtt": ["Table", "ConfiguredTableIdentifier"]}},
        },
    })


def _create_failures(events):
    """``(logical id, reason)`` of every CREATE_FAILED row, so a refusal names its cause."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"] == "CREATE_FAILED"]


def _listed_ids(cr, name):
    rows = paginate(cr, "list_configured_tables", "configuredTableSummaries")
    return [r["id"] for r in rows if r["name"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Clean Rooms configured table reads back through Clean Rooms with its rule.

    An update dropping the LIST rule and editing the description keeps the same table with its
    other properties and tags, and deleting the stack removes the table.
    """
    cf = ctx.client("cloudformation")
    cr = ctx.client("cleanrooms")
    database, table = _glue_source(ctx, ctx.client("glue"), ctx.client("s3"))
    stack = ctx.unique_name("sim2real-crcfn-rt-")
    name = ctx.unique_name("sim2real-crcfn-rt-table-")

    stack_id = create_stack(ctx, cf, stack, _template(name, database, table, "first revision"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_create_failures(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    # Ref and the identifier GetAtt against an independent, paginated list by the declared name.
    listed = until(lambda: _listed_ids(cr, name), bool)
    assert listed == [out["TableRef"]] == [out["TableId"]], (
        f"ListConfiguredTables ids {listed!r}, Ref {out['TableRef']!r}, GetAtt {out['TableId']!r}"
    )
    table_id = listed[0]
    arn = f"arn:{partition}:cleanrooms:{ctx.region}:{ctx.account}:configuredtable/{table_id}"
    got = cr.get_configured_table(configuredTableIdentifier=table_id)["configuredTable"]
    assert (out["TableArn"], got["arn"]) == (arn, arn), (
        f"GetAtt Arn {out['TableArn']!r}, service arn {got['arn']!r}, expected {arn!r}"
    )
    seen = {
        "name": got["name"], "description": got.get("description"),
        "glue": {k: got["tableReference"]["glue"][k] for k in ("databaseName", "tableName")},
        "allowedColumns": sorted(got["allowedColumns"]),
        "analysisMethod": got["analysisMethod"], "analysisRuleTypes": got["analysisRuleTypes"],
    }
    want = {
        "name": name, "description": "first revision",
        "glue": {"databaseName": database, "tableName": table},
        "allowedColumns": sorted(_COLUMNS),
        "analysisMethod": "DIRECT_QUERY", "analysisRuleTypes": ["LIST"],
    }
    assert seen == want, f"configured table reads {seen!r}, expected {want!r}"
    rule = cr.get_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="LIST")["analysisRule"]
    listed_rule = rule["policy"]["v1"]["list"]
    assert {k: listed_rule.get(k) for k in _RULE} == _RULE, f"LIST rule reads {listed_rule!r}"
    table_tags = cr.list_tags_for_resource(resourceArn=arn)["tags"]
    want_tags = {
        "sim2real": stack, "sim2real-configured-table": name,
        "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": "Table",
    }
    assert table_tags == want_tags, f"tags {table_tags!r}, expected {want_tags!r}"

    # Child before parent: the update drops the rule and edits the description in place.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(name, database, table, "second revision",
                                           with_rule=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"rule-removing update ended {status!r}"
    after = cr.get_configured_table(configuredTableIdentifier=table_id)["configuredTable"]
    kept = (after["id"], after["createTime"], after.get("description"), after["analysisRuleTypes"])
    assert kept == (table_id, got["createTime"], "second revision", []), (
        f"after the update the table reads id/createTime/description/rules {kept!r}"
    )
    unchanged = {
        "name": after["name"],
        "glue": {k: after["tableReference"]["glue"][k] for k in ("databaseName", "tableName")},
        "allowedColumns": sorted(after["allowedColumns"]), "analysisMethod": after["analysisMethod"],
    }
    assert unchanged == {k: want[k] for k in unchanged}, (
        f"the update changed untouched properties: {unchanged!r}"
    )
    tags_after = cr.list_tags_for_resource(resourceArn=arn)["tags"]
    assert tags_after == want_tags, f"tags after the update {tags_after!r}, expected {want_tags!r}"
    # The service names a LIST rule by its internal type in this message.
    rule_gone = ("ResourceNotFoundException",
                 f"No such analysis rule with configuredTableId: {table_id} "
                 "and type INTERSECTION_LIST")
    expect_error(lambda: cr.get_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="LIST"), *rule_gone)

    delete_stack(cf, stack_id)
    until_raises(lambda: cr.get_configured_table(configuredTableIdentifier=table_id))
    table_gone = ("ResourceNotFoundException", f"No such table '{table_id}'")
    expect_error(lambda: cr.get_configured_table(configuredTableIdentifier=table_id), *table_gone)
    assert _listed_ids(cr, name) == [], "the deleted configured table is still listed"
    expect_error(lambda: cr.update_configured_table(
        configuredTableIdentifier=table_id, description="after delete"), *table_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
