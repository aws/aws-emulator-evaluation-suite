"""deploy-bucket-v1-metadata-table-configuration-refused-and-rolled-back."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-bucket-v1-metadata-table-configuration-refused-and-rolled-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3", "s3tables"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack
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
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId, first waiting out a create or update; raise unless DELETE_COMPLETE."""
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
    """Poll ``fn()`` every 2 s until ``done(result)``, failing past the deadline; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId of ``name``; a stack never made is done."""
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
    """CreateStack tagged sim2real=<name>, its delete registered before the call is sent."""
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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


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


# ---- Check-specific: the templates, then run(). ----


def _destination_template(table_bucket, bucket):
    """A table bucket and a plain general purpose bucket, tagged alike."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Destination": {"Type": "AWS::S3Tables::TableBucket",
                            "Properties": {"TableBucketName": table_bucket}},
            "Source": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "Tags": [{"Key": "metadata-source", "Value": bucket}],
            }},
        },
        "Outputs": {
            "DestinationArn": {"Value": {"Ref": "Destination"}},
            "SourceRef": {"Value": {"Ref": "Source"}},
        },
    })


def _v1_template(bucket, destination_arn):
    """The same general purpose bucket, now naming a V1 metadata table in the table bucket."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Source": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "Tags": [{"Key": "metadata-source", "Value": bucket}],
                "MetadataTableConfiguration": {"S3TablesDestination": {
                    "TableBucketArn": destination_arn,
                    "TableName": "object_journal",
                }},
            }},
        },
        "Outputs": {
            "TableArn": {"Value": {"Fn::GetAtt": [
                "Source", "MetadataTableConfiguration.S3TablesDestination.TableArn"]}},
        },
    })


def _empty_table_bucket(tables, arn):
    """Delete every table, then every namespace, the table bucket holds; a gone bucket is done."""
    try:
        for table in paginate(tables, "list_tables", "tables", tableBucketARN=arn):
            tables.delete_table(tableBucketARN=arn, namespace=table["namespace"][0],
                                name=table["name"])
        for ns in paginate(tables, "list_namespaces", "namespaces", tableBucketARN=arn):
            tables.delete_namespace(tableBucketARN=arn, namespace=ns["namespace"][0])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _listed_buckets(s3, name):
    return [b["Name"] for b in paginate(s3, "list_buckets", "Buckets", Prefix=name)
            if b["Name"] == name]


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket whose MetadataTableConfiguration names a customer-managed table bucket fails in
    its handler and rolls back: metadata tables live only in the AWS managed table bucket
    (https://docs.aws.amazon.com/AmazonS3/latest/userguide/metadata-tables-restrictions.html)."""
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    tables = ctx.client("s3tables")
    table_bucket = ctx.unique_name("sim2real-v1meta-tb-")
    control_bucket = ctx.unique_name("sim2real-v1meta-ok-")
    refused_bucket = ctx.unique_name("sim2real-v1meta-no-")

    # Positive control: the destination table bucket and the twin bucket without the V1 property.
    control_id = create_stack(ctx, cf, ctx.unique_name("sim2real-v1meta-dest-"),
                              _destination_template(table_bucket, control_bucket))
    status = wait_stack(cf, control_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, control_id))!r}"
    )
    out = stack_outputs(cf, control_id)
    destination_arn = out["DestinationArn"]
    listed = [b["arn"] for b in paginate(tables, "list_table_buckets", "tableBuckets",
                                         prefix=table_bucket) if b["name"] == table_bucket]
    assert listed == [destination_arn], (
        f"ListTableBuckets found {listed!r} for the table bucket Ref {destination_arn!r}"
    )
    assert out["SourceRef"] == control_bucket, f"bucket Ref {out['SourceRef']!r}"
    found = until(lambda: _listed_buckets(s3, control_bucket), bool)
    assert found == [control_bucket], f"ListBuckets found {found!r} for the twin bucket"
    control_tags = s3.get_bucket_tagging(Bucket=control_bucket)["TagSet"]
    assert {t["Key"]: t["Value"] for t in control_tags}.get("metadata-source") == control_bucket, (
        f"twin bucket tags {control_tags!r}"
    )
    # Runs between the two stack deletes: whatever a metadata configuration put in the table
    # bucket is removed before its own stack deletes it.
    ctx.on_cleanup(lambda: _empty_table_bucket(tables, destination_arn))

    refused_id = create_stack(ctx, cf, ctx.unique_name("sim2real-v1meta-src-"),
                              _v1_template(refused_bucket, destination_arn))
    status = wait_stack(cf, refused_id)
    events = stack_events(cf, refused_id)
    assert status == "ROLLBACK_COMPLETE", (
        f"V1 metadata stack ended {status!r}: {decisive_rows(events)!r}"
    )
    rows = validation_rows(cf, refused_id)
    assert rows == [], f"refused by early validation, not by the bucket handler: {rows!r}"
    reason = failed_reason(events, "Source")
    match = _HANDLER_REASON.match(reason or "")
    assert match is not None, f"not a resource-handler failure reason: {reason!r}"

    # Rollback leaves no bucket under the refused name, and the table bucket gains nothing.
    left = until(lambda: _listed_buckets(s3, refused_bucket), lambda r: r == [])
    assert left == [], f"ListBuckets still lists the refused bucket: {left!r}"
    expect_error(lambda: s3.head_bucket(Bucket=refused_bucket), "404", "Not Found")
    namespaces = paginate(tables, "list_namespaces", "namespaces", tableBucketARN=destination_arn)
    held = paginate(tables, "list_tables", "tables", tableBucketARN=destination_arn)
    assert (namespaces, held) == ([], []), (
        f"after the refused deploy the table bucket holds namespaces {namespaces!r}, "
        f"tables {held!r}"
    )
    # The twin is untouched by the refused stack.
    still = s3.get_bucket_tagging(Bucket=control_bucket)["TagSet"]
    assert still == control_tags, f"twin bucket tags changed to {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
