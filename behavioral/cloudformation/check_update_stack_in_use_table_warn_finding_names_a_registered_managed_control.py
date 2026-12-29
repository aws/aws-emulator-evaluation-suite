"""update-stack-in-use-table-warn-finding-names-a-registered-managed-control."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stack-in-use-table-warn-finding-names-a-registered-managed-control"
GROUP = "proactive-controls"
SERVICES = ["cloudformation"]

CONTROL_TYPE = "AWS::Controls::DynamoDBTableInUseRemoved"
RULE_ID = "DYNAMODB_TABLE_IN_USE_REMOVED"


def _body(with_table: bool) -> str:
    resources: dict = {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}
    if with_table:
        resources["Orders"] = {
            "Type": "AWS::DynamoDB::Table",
            "Properties": {
                "BillingMode": "PAY_PER_REQUEST",
                "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
                "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            },
        }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _gone_ok(undo, *missing: str):
    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return wrapped


def _remove_stack(cfn, sid: str) -> None:
    cfn.delete_stack(StackName=sid)
    limit = time.monotonic() + 600
    while True:
        state = cfn.describe_stacks(StackName=sid)["Stacks"][0]["StackStatus"]
        if state == "DELETE_COMPLETE":
            return
        if state == "DELETE_FAILED" or time.monotonic() > limit:
            raise AssertionError(f"stack delete reached {state!r}")
        time.sleep(2)


def _settle(ctx, cfn, sid: str) -> str:
    """The stack's status once no operation is in progress."""
    left = ctx.time_left()
    limit = time.monotonic() + (600.0 if left is None else max(30.0, min(600.0, left - 240)))
    while True:
        state = cfn.describe_stacks(StackName=sid)["Stacks"][0]["StackStatus"]
        if not state.endswith("_IN_PROGRESS"):
            return state
        if time.monotonic() > limit:
            raise AssertionError(f"stack still {state!r} when its wait ran out")
        time.sleep(2)


def _until_metric(ctx, cw, table: str) -> None:
    """Wait until CloudWatch holds a write-capacity datapoint for ``table``."""
    left = ctx.time_left()
    limit = time.monotonic() + (600.0 if left is None else max(30.0, min(600.0, left - 300)))
    while True:
        now = datetime.datetime.now(datetime.timezone.utc)
        series = cw.get_metric_data(
            MetricDataQueries=[{
                "Id": "writes",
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
            StartTime=now - datetime.timedelta(hours=1),
            EndTime=now,
        )["MetricDataResults"][0]["Values"]
        if any(v > 0 for v in series):
            return
        if time.monotonic() > limit:
            raise AssertionError("the table's write never reached ConsumedWriteCapacityUnits")
        time.sleep(2)


def _table_gone(ctx, ddb, table: str) -> tuple:
    left = ctx.time_left()
    limit = time.monotonic() + (300.0 if left is None else max(30.0, min(300.0, left - 120)))
    while True:
        try:
            state = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > limit:
            raise AssertionError(f"the removed table is still {state!r}")
        time.sleep(2)


def _findings(ctx, cfn, sid: str, wanted: str) -> list:
    """The stack's validation events, re-read until ``wanted`` appears or the wait runs out."""
    left = ctx.time_left()
    limit = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 200)))
    while True:
        found, token = [], None
        while True:
            page = cfn.describe_events(StackName=sid, **({"NextToken": token} if token else {}))
            found.extend(e for e in page["OperationEvents"] if e.get("ValidationName"))
            token = page.get("NextToken")
            if not token:
                break
        if any(e["ValidationName"] == wanted for e in found) or time.monotonic() > limit:
            return found
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Under the default-on WARN control an update removing a used table proceeds and deletes it,
    and the stack's DescribeEvents finding names a control the registry lists as AWS_MANAGED.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/aws-managed-proactive-controls.html
    """
    cfn = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    cw = ctx.client("cloudwatch")
    name = ctx.unique_name("sim2real-cfnwarn-")

    sid = cfn.create_stack(
        StackName=name, TemplateBody=_body(True), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_gone_ok(lambda s=sid: _remove_stack(cfn, s), "ValidationError"))
    stack_arn = (rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                 rf"stack/{re.escape(name)}/[0-9a-f-]{{36}}")
    assert re.fullmatch(stack_arn, sid), f"CreateStack StackId is not this stack's ARN: {sid!r}"
    created = _settle(ctx, cfn, sid)
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"

    table = cfn.describe_stack_resource(StackName=sid, LogicalResourceId="Orders")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert re.fullmatch(rf"{re.escape(name)}-Orders-[A-Za-z0-9]+", table), (
        f"the table's physical id is not a name generated from the stack and logical id: {table!r}"
    )
    ddb.put_item(TableName=table, Item={"id": {"S": "order-1"}})
    _until_metric(ctx, cw, table)

    cfn.update_stack(StackName=sid, TemplateBody=_body(False))
    updated = _settle(ctx, cfn, sid)
    assert updated == "UPDATE_COMPLETE", f"a WARN control must let the update finish; got {updated!r}"
    gone = _table_gone(ctx, ddb, table)
    want = ("ResourceNotFoundException", f"Requested resource not found: Table: {table} not found")
    assert gone == want, f"reading the removed table: expected {want!r}, got {gone!r}"

    last_ops = cfn.describe_stacks(StackName=sid)["Stacks"][0].get("LastOperations") or []
    update_ops = {o["OperationId"] for o in last_ops if o.get("OperationType") == "UPDATE_STACK"}
    assert len(update_ops) == 1, f"LastOperations holds {last_ops!r}, expected one UPDATE_STACK"
    op_id = next(iter(update_ops))
    assert isinstance(op_id, str) and re.fullmatch(r"[A-Za-z0-9-]{1,128}", op_id), (
        f"the update's OperationId is not a non-empty id of at most 128 characters: {op_id!r}"
    )

    expected_name = f"{RULE_ID} | {CONTROL_TYPE}"
    found = _findings(ctx, cfn, sid, expected_name)
    hits = [e for e in found if e["ValidationName"] == expected_name]
    assert len(hits) == 1, (
        f"expected one {expected_name!r} finding, got {sorted(e['ValidationName'] for e in found)!r}"
    )
    hit = hits[0]
    shape = (hit.get("OperationId") in update_ops, hit.get("ValidationStatus"),
             hit.get("ValidationFailureMode"), hit.get("LogicalResourceId"))
    assert shape == (True, "FAILED", "WARN", "Orders"), (
        f"(on the update operation, ValidationStatus, ValidationFailureMode, LogicalResourceId) "
        f"was {shape!r}"
    )

    control = hit["ValidationName"].rsplit(" | ", 1)[-1]
    described = cfn.describe_type(Type="HOOK", TypeName=control)
    # A type AWS publishes carries an ARN with an empty account field.
    type_arn = (rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}::type/hook/"
                rf"{re.escape(control.replace('::', '-'))}")
    got = (described.get("TypeName"), described.get("Visibility"),
           bool(re.fullmatch(type_arn, described.get("Arn") or "")))
    assert got == (CONTROL_TYPE, "PUBLIC", True), (
        f"DescribeType of the finding's control answered (TypeName, Visibility, AWS-published "
        f"type ARN) {got!r}; Arn {described.get('Arn')!r}"
    )

    def listed(category: str) -> dict:
        arns: dict = {}
        for page in cfn.get_paginator("list_types").paginate(
            Type="HOOK", Visibility="PUBLIC",
            Filters={"Category": category, "TypeNamePrefix": control},
        ):
            arns.update((t["TypeName"], t.get("TypeArn")) for t in page["TypeSummaries"])
        return arns

    managed = listed("AWS_MANAGED")
    assert managed.get(control) == described["Arn"], (
        f"ListTypes AWS_MANAGED hooks under the control's name gave {sorted(managed)!r}, "
        f"expected it with the DescribeType ARN"
    )
    third_party = listed("THIRD_PARTY")
    assert control not in third_party, (
        f"ListTypes THIRD_PARTY hooks under the control's name also gave it: {sorted(third_party)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
