"""describe-events-change-set-reports-in-use-table-removal-finding."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-events-change-set-reports-in-use-table-removal-finding"
GROUP = "proactive-controls"
SERVICES = ["cloudformation"]

CONTROL = "AWS::Controls::DynamoDBTableInUseRemoved"
# DescribeEvents names a finding as "<rule id> | <control type name>".
VALIDATION = f"DYNAMODB_TABLE_IN_USE_REMOVED | {CONTROL}"


def _table(tag: str) -> dict:
    return {
        "Type": "AWS::DynamoDB::Table",
        "Properties": {
            "BillingMode": "PAY_PER_REQUEST",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
            "Tags": [{"Key": "sim2real", "Value": tag}],
        },
    }


def _template(*tables: str) -> str:
    resources = {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}
    for logical in tables:
        resources[logical] = _table(CHECK)
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 600
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack teardown ended in {status!r}")
        time.sleep(2)


def _stack_terminal(ctx, cfn, stack_id: str) -> str:
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(30.0, min(600.0, left - 240)))
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} at its deadline")
        time.sleep(2)


def _change_set_terminal(ctx, cfn, cs_id: str) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(30.0, min(300.0, left - 200)))
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED", "DELETE_COMPLETE", "DELETE_FAILED"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} at its deadline")
        time.sleep(2)


def _write_seen(ctx, cw, table: str) -> None:
    """Poll the table's ConsumedWriteCapacityUnits until the write shows in CloudWatch."""
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(30.0, min(600.0, left - 300)))
    while True:
        end = datetime.datetime.now(datetime.timezone.utc)
        res = cw.get_metric_data(
            MetricDataQueries=[{
                "Id": "w",
                "MetricStat": {
                    "Metric": {
                        "Namespace": "AWS/DynamoDB",
                        "MetricName": "ConsumedWriteCapacityUnits",
                        "Dimensions": [{"Name": "TableName", "Value": table}],
                    },
                    "Period": 60,
                    "Stat": "Sum",
                },
            }],
            StartTime=end - datetime.timedelta(hours=1),
            EndTime=end,
        )
        if any(v > 0 for v in res["MetricDataResults"][0]["Values"]):
            return
        if time.monotonic() > deadline:
            raise AssertionError("no ConsumedWriteCapacityUnits datapoint for the written table")
        time.sleep(2)


def _validation_events(ctx, cfn, cs_id: str) -> list:
    """Every validation event of the change set, read again until the in-use finding shows."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 200)))
    while True:
        events, token = [], None
        while True:
            page = cfn.describe_events(ChangeSetName=cs_id, **({"NextToken": token} if token else {}))
            events.extend(e for e in page["OperationEvents"] if e.get("ValidationName"))
            token = page.get("NextToken")
            if not token:
                break
        if any(e["ValidationName"] == VALIDATION for e in events) or time.monotonic() > deadline:
            return events
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A change set removing a DynamoDB table that consumed capacity gets a WARN finding from the
    default-on in-use control in DescribeEvents, and an idle table removed beside it gets none.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/aws-managed-proactive-controls-findings.html
    """
    cfn = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    cw = ctx.client("cloudwatch")
    stack = ctx.unique_name("sim2real-cfnctl-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template("UsedTable", "IdleTable"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_teardown(lambda s=stack_id: _delete_stack(cfn, s), "ValidationError"))
    arn_head = rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}"
    assert re.fullmatch(rf"{arn_head}:stack/{re.escape(stack)}/[0-9a-f-]{{36}}", stack_id), (
        f"CreateStack StackId is not a stack ARN for the name sent: {stack_id!r}"
    )
    status = _stack_terminal(ctx, cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended in {status!r}"

    physical = {
        r["LogicalResourceId"]: r["PhysicalResourceId"]
        for r in cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    }
    used = physical["UsedTable"]
    assert re.fullmatch(rf"{re.escape(stack)}-UsedTable-[A-Za-z0-9]+", used), (
        f"the table's physical id is not a name generated from the stack and logical id: {used!r}"
    )
    ddb.put_item(TableName=used, Item={"pk": {"S": "in-use"}})
    _write_seen(ctx, cw, used)

    cs_name = ctx.unique_name("sim2real-cs-")
    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=cs_name,
        ChangeSetType="UPDATE", TemplateBody=_template(),
    )["Id"]
    assert re.fullmatch(rf"{arn_head}:changeSet/{re.escape(cs_name)}/[0-9a-f-]{{36}}", cs_id), (
        f"CreateChangeSet Id is not a change set ARN for the name sent: {cs_id!r}"
    )
    cs = _change_set_terminal(ctx, cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"a WARN finding must not fail the change set; it ended {cs['Status']!r}"
    )
    removed = {c["ResourceChange"]["LogicalResourceId"] for c in cs["Changes"]
               if c["ResourceChange"]["Action"] == "Remove"}
    assert removed == {"UsedTable", "IdleTable"}, f"change set removes {sorted(removed)!r}"

    findings = _validation_events(ctx, cfn, cs_id)
    mine = [e for e in findings if e["ValidationName"] == VALIDATION]
    assert len(mine) == 1, (
        f"expected one {VALIDATION!r} finding, got {len(mine)}; validations seen: "
        f"{sorted({e['ValidationName'] for e in findings})!r}"
    )
    finding = mine[0]
    got = (finding.get("EventType"), finding.get("ValidationStatus"),
           finding.get("ValidationFailureMode"), finding.get("LogicalResourceId"))
    assert got == ("VALIDATION_ERROR", "FAILED", "WARN", "UsedTable"), (
        f"finding (EventType, ValidationStatus, ValidationFailureMode, LogicalResourceId) was {got!r}; "
        f"{ {k: v for k, v in finding.items() if k != 'ValidationStatusReason'}!r}"
    )
    assert finding.get("StackId") == stack_id, "the finding names a different stack"

    stack_after = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert stack_after == "CREATE_COMPLETE", f"an unexecuted change set moved the stack to {stack_after!r}"
    assert ddb.describe_table(TableName=used)["Table"]["TableStatus"] == "ACTIVE", (
        "the in-use table must survive an unexecuted change set"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
