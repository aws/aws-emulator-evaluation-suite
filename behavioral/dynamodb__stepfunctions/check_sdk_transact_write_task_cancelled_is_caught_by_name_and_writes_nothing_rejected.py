"""sdk-transact-write-task-cancelled-is-caught-by-name-and-writes-nothing-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-transact-write-task-cancelled-is-caught-by-name-and-writes-nothing-rejected"
GROUP = "sdk-integration-errors"
SERVICES = ["dynamodb", "stepfunctions"]


def _definition(table: str) -> str:
    """Two conditional Puts in one transaction; a cancellation is caught by its error name."""
    def put(key_path: str, tag_path: str) -> dict:
        return {"Put": {"TableName": table,
                        "Item": {"id": {"S.$": key_path}, "tag": {"S.$": tag_path}},
                        "ConditionExpression": "attribute_not_exists(id)"}}

    return json.dumps({
        "StartAt": "Write",
        "States": {
            "Write": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:dynamodb:transactWriteItems",
                "Parameters": {"TransactItems": [put("$.first", "$.tag"),
                                                 put("$.second", "$.tag")]},
                "ResultSelector": {"wrote": True},
                "Catch": [
                    {"ErrorEquals": ["DynamoDb.TransactionCanceledException"],
                     "ResultPath": "$.failure", "Next": "Cancelled"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.failure", "Next": "Other"},
                ],
                "End": True,
            },
            "Cancelled": {"Type": "Pass", "Parameters": {"branch": "cancelled",
                                                         "failure.$": "$.failure"}, "End": True},
            "Other": {"Type": "Pass", "Parameters": {"branch": "other",
                                                     "failure.$": "$.failure"}, "End": True},
        },
    })


def _without_cleanup_error(fn, *gone: str):
    """Cleanup wrapper: the named not-found codes mean already deleted; anything else raises."""
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return call


def _delete_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _run_sync(sfn, machine: str, payload: dict) -> dict:
    """One synchronous Express execution; returns status and the parsed output."""
    out = sfn.start_sync_execution(stateMachineArn=machine, input=json.dumps(payload))
    return {"status": out["status"], "output": json.loads(out.get("output") or "null"),
            "error": out.get("error"), "cause": out.get("cause")}


def _tag_of(ddb, table: str, key: str):
    item = ddb.get_item(TableName=table, Key={"id": {"S": key}}, ConsistentRead=True).get("Item")
    return None if item is None else item["tag"]["S"]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems SDK task whose second Put fails its condition is cancelled whole: the
    workflow catches DynamoDb.TransactionCanceledException by name and neither item changes, and
    the identical input commits once the conflicting item is gone.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/supported-services-awssdk.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    table = ctx.unique_name("sim2real-xsvc-sfntx-")
    role = ctx.unique_name("sim2real-xsvc-sfntx-")
    machine_name = ctx.unique_name("sim2real-xsvc-sfntx-")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}], Tags=labels)
    ctx.on_cleanup(_without_cleanup_error(lambda: _delete_table(ddb, table),
                                          "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    iam.create_role(
        RoleName=role, Tags=labels,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))
    ctx.on_cleanup(_without_cleanup_error(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="transact-put",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:ConditionCheckItem"],
            "Resource": table_arn}]}))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    # A fresh role can be refused by the state machine create until IAM propagates.
    machine = None
    for attempt in range(8):
        try:
            machine = sfn.create_state_machine(
                name=machine_name, definition=_definition(table), roleArn=role_arn,
                type="EXPRESS", tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 16.0))
    ctx.on_cleanup(_without_cleanup_error(
        lambda arn=machine: sfn.delete_state_machine(stateMachineArn=arn),
        "StateMachineDoesNotExist"))

    # Positive control: two fresh keys commit together. The role's permissions reach the task
    # only after IAM propagates, which surfaces as the catch-all branch, so that is retried.
    for attempt in range(8):
        control = _run_sync(sfn, machine, {"first": "c1", "second": "c2", "tag": "control"})
        branch = (control["output"] or {}).get("branch")
        if control["status"] == "SUCCEEDED" and branch != "other" or attempt == 7:
            break
        time.sleep(min(2.0 * 2 ** attempt, 16.0))
    assert control["status"] == "SUCCEEDED" and control["output"] == {"wrote": True}, (
        f"the control transaction did not commit: {control!r}")
    assert (_tag_of(ddb, table, "c1"), _tag_of(ddb, table, "c2")) == ("control", "control"), (
        "the control transaction's two items are not both stored with tag 'control'")

    # Break one thing: the second key already exists, so its Put fails its condition.
    refused = _run_sync(sfn, machine, {"first": "n1", "second": "c2", "tag": "refused"})
    assert refused["status"] == "SUCCEEDED", (
        f"a caught cancellation still ends the workflow SUCCEEDED, got {refused!r}")
    out = refused["output"] or {}
    failure = out.get("failure") or {}
    cause = re.sub(r"Request ID: [A-Za-z0-9-]+", "Request ID: <id>", failure.get("Cause") or "")
    # The SDK attempt count varies with retries, so only its presence is graded.
    cause = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", cause)
    got = (out.get("branch"), failure.get("Error"), cause)
    want = (
        "cancelled", "DynamoDb.TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, ConditionalCheckFailed] (Service: DynamoDb, Status Code: 400, "
        "Request ID: <id>) (SDK Attempt Count: <n>)",
    )
    assert got == want, f"the cancelled transaction reached {got!r}, expected {want!r}"
    assert _tag_of(ddb, table, "n1") is None, (
        "the first Put of a cancelled transaction was written anyway")
    assert _tag_of(ddb, table, "c2") == "control", (
        f"the conflicting item changed to {_tag_of(ddb, table, 'c2')!r}; expected 'control'")

    # Restore: remove the conflicting item and send the identical input again.
    ddb.delete_item(TableName=table, Key={"id": {"S": "c2"}})
    again = _run_sync(sfn, machine, {"first": "n1", "second": "c2", "tag": "refused"})
    assert again["status"] == "SUCCEEDED" and again["output"] == {"wrote": True}, (
        f"the identical transaction did not commit once the conflict was removed: {again!r}")
    assert (_tag_of(ddb, table, "n1"), _tag_of(ddb, table, "c2")) == ("refused", "refused"), (
        "after the conflict was removed the transaction's two items are not both stored")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
