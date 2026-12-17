"""topic-rule-dynamodb-action-unknown-hash-key-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-rule-dynamodb-action-unknown-hash-key-type-rejected"
GROUP = "rule-action-validation"
SERVICES = ["dynamodb", "iot"]

_LABEL = [{"Key": "sim2real", "Value": "iot-ddb-hash-key-type"}]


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


def _rule(sql: str, role_arn: str, table: str, key_type: str) -> dict:
    return {"sql": sql, "awsIotSqlVersion": "2016-03-23", "ruleDisabled": False,
            "actions": [{"dynamoDB": {
                "roleArn": role_arn, "tableName": table, "hashKeyField": "device",
                "hashKeyValue": "${topic(3)}", "hashKeyType": key_type}}]}


def _create_with_retry(iot, name: str, payload: dict, budget_s: float) -> None:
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
    """CreateTopicRule refuses a dynamoDB action whose hashKeyType is neither STRING nor NUMBER and
    stores no rule, while the same rule with hashKeyType STRING is created under that name.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/dynamodb-rule-action.html
    """
    iot = ctx.client("iot")
    unchecked_iot = ctx.client("iot", config=Config(parameter_validation=False))
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-ddb-keytype-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "device", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "device", "KeyType": "HASH"}],
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-ddb-keytype-writer-")
    policy = "put-item-on-the-table"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]}))

    rule = ctx.unique_name("sim2real_xsvc_ddb_keytype_").replace("-", "_")
    sql = f"SELECT * FROM 'sim2real/{rule}/+'"
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule)))

    got = _refused(lambda: unchecked_iot.create_topic_rule(
        ruleName=rule, topicRulePayload=_rule(sql, role_arn, table, "BOOLEAN")))
    assert got == ("InvalidRequestException", "1 validation error detected: Value 'BOOLEAN' at "
                   "'topicRulePayload.actions.1.member.dynamoDB.hashKeyType' failed to satisfy "
                   "constraint: Member must satisfy enum value set: [NUMBER, STRING]"), (
        f"a dynamoDB action with hashKeyType BOOLEAN was answered {got!r}")

    absent = _refused(lambda: iot.get_topic_rule(ruleName=rule))
    assert absent == ("UnauthorizedException", f"Access to topic rule '{rule}' was denied"), (
        f"after the refused create, GetTopicRule answered {absent!r} instead of the missing-rule "
        "refusal")

    _create_with_retry(iot, rule, _rule(sql, role_arn, table, "STRING"), _budget_s(ctx, 120.0))
    action = iot.get_topic_rule(ruleName=rule)["rule"]["actions"][0]["dynamoDB"]
    assert action.get("hashKeyType") == "STRING", (
        f"the rule created with hashKeyType STRING stores {action.get('hashKeyType')!r}")
    assert (action.get("tableName"), action.get("hashKeyField")) == (table, "device"), (
        f"the stored dynamoDB action is {action!r}, expected table {table!r} keyed on 'device'")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
