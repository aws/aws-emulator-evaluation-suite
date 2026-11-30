"""deploy-named-table-import-source-change-rejected-and-items-kept."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-named-table-import-source-change-rejected-and-items-kept"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb", "s3"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _body(table: str, bucket: str, prefix: str, stage: str) -> str:
    """A table with a fixed name, loaded from one S3 prefix and tagged with a stage label."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Ledger": {
                "Type": "AWS::DynamoDB::Table",
                "Properties": {
                    "TableName": table,
                    "BillingMode": "PAY_PER_REQUEST",
                    "AttributeDefinitions": [{"AttributeName": "entry", "AttributeType": "S"}],
                    "KeySchema": [{"AttributeName": "entry", "KeyType": "HASH"}],
                    "ImportSourceSpecification": {
                        "InputFormat": "CSV",
                        "S3BucketSource": {"S3Bucket": bucket, "S3KeyPrefix": prefix},
                    },
                    "Tags": [{"Key": "sim2real", "Value": table}, {"Key": "stage", "Value": stage}],
                },
            },
        },
    })


def _settle(cfn, stack: str, budget_s: float) -> dict:
    """Poll the stack until it leaves every in-progress status."""
    deadline = time.monotonic() + budget_s
    while True:
        found = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if found["StackStatus"] in _SETTLED:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {found['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _planned_change(cfn, stack: str, name: str, body: str, budget_s: float) -> tuple:
    """Plan ``body`` as an update change set and return its single resource change, with the
    property-level details that force recreation."""
    cfn.create_change_set(StackName=stack, ChangeSetName=name, TemplateBody=body,
                          ChangeSetType="UPDATE")
    deadline = time.monotonic() + budget_s
    while True:
        plan = cfn.describe_change_set(StackName=stack, ChangeSetName=name)
        if plan["Status"] not in {"CREATE_PENDING", "CREATE_IN_PROGRESS"}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {plan['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)
    assert plan["Status"] == "CREATE_COMPLETE", f"the change set ended {plan['Status']!r}"
    assert len(plan["Changes"]) == 1, f"the change set plans {len(plan['Changes'])} changes"
    change = plan["Changes"][0]["ResourceChange"]
    recreations = sorted(
        (d["Target"].get("Name"), d["Target"].get("RequiresRecreation")) for d in change["Details"]
        if d["Target"]["Attribute"] == "Properties"
        and d["Target"].get("RequiresRecreation", "Never") != "Never"
    )
    return change["LogicalResourceId"], change["Action"], change["Replacement"], recreations


def _ledger_events(cfn, stack: str) -> list:
    """The stack's events for the Ledger resource, oldest first."""
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=stack)
    found = [e for p in pages for e in p["StackEvents"] if e["LogicalResourceId"] == "Ledger"]
    return found[::-1]


def _entries(ddb, table: str) -> dict:
    """Every item of ``table`` as entry -> amount, read consistently across all pages."""
    seen = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            seen[item["entry"]["S"]] = item["amount"]["S"]
    return seen


def _stage_tag(ddb, arn: str, want: str, budget_s: float) -> str:
    """Poll the table's tags until ``stage`` reads ``want``, and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        tags_now = ddb.list_tags_of_resource(ResourceArn=arn)["Tags"]
        stage = {t["Key"]: t["Value"] for t in tags_now}.get("stage")
        if stage == want:
            return stage
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage tag still reads {stage!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack: str, budget_s: float) -> None:
    try:
        cfn.delete_stack(StackName=stack)
        end = _settle(cfn, stack, budget_s)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return
        raise
    if end["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end['StackStatus']!r}")


def _drop_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise


def _left(ctx, cap: float) -> float:
    remaining = ctx.time_left()
    return cap if remaining is None else max(30.0, min(cap, remaining - 30.0))


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A table with a custom TableName cannot be replaced, so changing its create-only
    ImportSourceSpecification, which a change set plans as a replacement, fails the update before
    any new table is started and rolls back with the table and its items intact.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-importsourcespecification.html
    """
    cfn = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-impkeep-").lower()
    stack = ctx.unique_name("sim2real-xsvc-impkeep-")
    table = ctx.unique_name("sim2real-xsvc-ledger-")

    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": stack}]})
    s3.put_object(Bucket=bucket, Key="opening/rows.csv", Body=b"entry,amount\ne-1,10\ne-2,25\n")
    s3.put_object(Bucket=bucket, Key="closing/rows.csv", Body=b"entry,amount\ne-9,99\n")

    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack, _left(ctx, 900)))
    cfn.create_stack(StackName=stack, TemplateBody=_body(table, bucket, "opening/", "one"),
                     Tags=[{"Key": "sim2real", "Value": stack}])
    built = _settle(cfn, stack, _left(ctx, 900))
    assert built["StackStatus"] == "CREATE_COMPLETE", f"the import stack ended {built['StackStatus']!r}"
    before = ddb.describe_table(TableName=table)["Table"]
    assert _entries(ddb, table) == {"e-1": "10", "e-2": "25"}, (
        f"the imported table holds {_entries(ddb, table)!r}"
    )

    # The legal neighbour: a mutable property of the same table updates in place.
    cfn.update_stack(StackName=stack, TemplateBody=_body(table, bucket, "opening/", "two"))
    tagged = _settle(cfn, stack, _left(ctx, 600))
    assert tagged["StackStatus"] == "UPDATE_COMPLETE", (
        f"the tag-only update ended {tagged['StackStatus']!r}"
    )
    stage = _stage_tag(ddb, before["TableArn"], "two", _left(ctx, 120))
    assert stage == "two", f"the stage tag reads {stage!r} after the in-place update"
    kept = ddb.describe_table(TableName=table)["Table"]
    assert kept["TableId"] == before["TableId"], "the tag-only update replaced the table"

    change_set = ctx.unique_name("sim2real-impkeep-cs-")
    planned = _planned_change(cfn, stack, change_set, _body(table, bucket, "closing/", "two"),
                              _left(ctx, 300))
    assert planned == ("Ledger", "Modify", "True", [("ImportSourceSpecification", "Always")]), (
        f"the prefix change is planned as (resource, action, replacement, recreations) {planned!r}"
    )
    seen = _ledger_events(cfn, stack)
    cfn.execute_change_set(StackName=stack, ChangeSetName=change_set)
    refused = _settle(cfn, stack, _left(ctx, 900))
    assert refused["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"the prefix change on a named table ended {refused['StackStatus']!r}"
    )
    during = [e for e in _ledger_events(cfn, stack) if e["EventId"] not in {s["EventId"] for s in seen}]
    statuses = [e["ResourceStatus"] for e in during]
    assert statuses[:1] == ["UPDATE_FAILED"], (
        f"the Ledger resource went through {statuses!r} during the refused update"
    )
    assert during[0].get("PhysicalResourceId") == table, (
        "the failed update event does not name the existing custom-named table"
    )
    assert not {"CREATE_IN_PROGRESS", "CREATE_COMPLETE"} & set(statuses), (
        f"a replacement table was started during the refused update: {statuses!r}"
    )

    after = ddb.describe_table(TableName=table)["Table"]
    assert after["TableId"] == before["TableId"], "the named table was replaced despite the refusal"
    assert after["TableStatus"] == "ACTIVE", f"the kept table is {after['TableStatus']!r}"
    assert _entries(ddb, table) == {"e-1": "10", "e-2": "25"}, (
        f"after the refused change the table holds {_entries(ddb, table)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
