"""topic-rule-dynamodbv2-action-without-role-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-rule-dynamodbv2-action-without-role-arn-rejected"
GROUP = "rule-action-validation"
SERVICES = ["dynamodb", "iot"]

_LABEL = [{"Key": "sim2real", "Value": "iot-ddbv2-role-required"}]


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, cut to what the runner has left less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, yet it returned {answer!r}")


def _remove_table(ddb, name: str) -> None:
    _teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _remove_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _payload(sql: str, action: dict) -> dict:
    return {"sql": sql, "awsIotSqlVersion": "2016-03-23", "ruleDisabled": False,
            "actions": [{"dynamoDBv2": action}]}


def _create_once_role_is_usable(iot, name: str, payload: dict, budget_s: float) -> None:
    """CreateTopicRule, retried while IoT cannot yet use the new role (IAM propagation)."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=name, topicRulePayload=payload)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            if time.monotonic() + pause > deadline:
                raise AssertionError(f"CreateTopicRule kept refusing the new role: {exc!r}")
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _delete_topic_rule_checked(iot, **kwargs) -> None:
    """DeleteTopicRule; its UnauthorizedException counts as done only once ListTopicRules stops
    listing the rule, read again for up to 10 s since the listing can lag a delete."""
    try:
        iot.delete_topic_rule(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "UnauthorizedException":
            raise
        deadline = time.monotonic() + 10
        while True:
            names, token = set(), None
            try:
                while True:
                    page = iot.list_topic_rules(**({"nextToken": token} if token else {}))
                    names.update(r.get("ruleName") for r in page.get("rules", []))
                    token = page.get("nextToken")
                    if not token:
                        break
            except Exception:
                raise exc
            if kwargs["ruleName"] not in names:
                return
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTopicRule refuses a dynamoDBv2 action that names no roleArn and stores no rule, while
    the same rule with a role allowed dynamodb:PutItem on the table is created under that name.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/dynamodb-v2-rule-action.html
    """
    iot = ctx.client("iot")
    unchecked_iot = ctx.client("iot", config=Config(parameter_validation=False))
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-ddbv2-norole-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "device", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "device", "KeyType": "HASH"}],
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    rule = ctx.unique_name("sim2real_xsvc_ddbv2_norole_").replace("-", "_")
    sql = f"SELECT * FROM 'sim2real/{rule}'"
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule)))

    got = _refused(lambda: unchecked_iot.create_topic_rule(
        ruleName=rule, topicRulePayload=_payload(sql, {"putItem": {"tableName": table}})))
    assert got == ("InvalidRequestException", "1 validation error detected: Value null at "
                   "'topicRulePayload.actions.1.member.dynamoDBv2.roleArn' failed to satisfy "
                   "constraint: Member must not be null"), (
        f"a dynamoDBv2 action without roleArn was answered {got!r}")

    absent = _refused(lambda: iot.get_topic_rule(ruleName=rule))
    assert absent == ("UnauthorizedException", f"Access to topic rule '{rule}' was denied"), (
        f"after the refused create, GetTopicRule answered {absent!r} instead of the missing-rule "
        "refusal")

    role = ctx.unique_name("sim2real-xsvc-ddbv2-writer-")
    policy = "put-item-on-one-table"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role, policy))
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]}))

    _create_once_role_is_usable(
        iot, rule, _payload(sql, {"roleArn": role_arn, "putItem": {"tableName": table}}),
        _budget_s(ctx, 120.0))

    stored = iot.get_topic_rule(ruleName=rule)["rule"]
    actions = stored["actions"]
    assert actions == [{"dynamoDBv2": {"roleArn": role_arn, "putItem": {"tableName": table}}}], (
        f"the rule created with a role holds actions {actions!r}, expected the one dynamoDBv2 "
        "action naming that role and table")
    assert stored["sql"] == sql, f"the stored rule's SQL is {stored['sql']!r}, expected {sql!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
