"""topic-rule-dynamodbv2-table-name-template-routes-by-topic-level."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-rule-dynamodbv2-table-name-template-routes-by-topic-level"
GROUP = "rule-invocation"
SERVICES = ["dynamodb", "iot"]

_LABEL = [{"Key": "sim2real", "Value": "iot-ddbv2-table-template"}]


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


def _remove_table(ddb, name: str) -> None:
    _teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _remove_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _create_rule(iot, name: str, payload: dict, budget_s: float) -> None:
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


def _deliver(data, ddb, table: str, topic: str, body: dict, budget_s: float) -> dict:
    """Publish body to topic until its item is readable in table; re-publish covers rule warm-up."""
    deadline = time.monotonic() + budget_s
    key = {"reading": {"S": body["reading"]}}
    sends = 0
    while sends < 12:
        data.publish(topic=topic, qos=1, payload=json.dumps(body).encode())
        sends += 1
        settle = time.monotonic() + 15.0
        while time.monotonic() < min(settle, deadline):
            item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
            if item:
                return item
            time.sleep(2.0)
        if time.monotonic() >= deadline:
            break
    raise AssertionError(
        f"no item {body['reading']!r} reached {table!r} after {sends} publishes to {topic!r}")


def _scan_keys(ddb, table: str) -> set[str]:
    keys: set[str] = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        keys.update(i["reading"]["S"] for i in page["Items"])
    return keys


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A dynamoDBv2 action whose tableName is the template ${topic(3)} writes each message to the
    table named by its topic's third level, so one rule fans two topics out to two tables.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/dynamodb-v2-rule-action.html
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    tables = [ctx.unique_name("sim2real-xsvc-ddbv2-east-"),
              ctx.unique_name("sim2real-xsvc-ddbv2-west-")]
    for name in tables:
        ddb.create_table(
            TableName=name, BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": "reading", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "reading", "KeyType": "HASH"}],
            Tags=_LABEL,
        )
        ctx.on_cleanup(lambda t=name: _remove_table(ddb, t))
    arns = []
    for name in tables:
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        arns.append(ddb.describe_table(TableName=name)["Table"]["TableArn"])

    role = ctx.unique_name("sim2real-xsvc-ddbv2-router-")
    policy = "put-item-on-both-tables"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": arns}]}))

    rule = ctx.unique_name("sim2real_xsvc_ddbv2_router_").replace("-", "_")
    root = f"sim2real/{rule}"
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule)))
    _create_rule(iot, rule, {
        "sql": f"SELECT * FROM '{root}/+'", "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"dynamoDBv2": {"roleArn": role_arn,
                                    "putItem": {"tableName": "${topic(3)}"}}}],
    }, _budget_s(ctx, 120.0))

    bodies = [{"reading": f"r-{i}", "celsius": 20 + i, "site": name}
              for i, name in enumerate(tables)]
    for name, body in zip(tables, bodies):
        item = _deliver(data, ddb, name, f"{root}/{name}", body, _budget_s(ctx, 180.0))
        want = {"reading": {"S": body["reading"]}, "celsius": {"N": str(body["celsius"])},
                "site": {"S": name}}
        assert item == want, f"the item written to {name!r} is {item!r}, expected {want!r}"

    for name, body in zip(tables, bodies):
        keys = _scan_keys(ddb, name)
        assert keys == {body["reading"]}, (
            f"table {name!r} holds readings {sorted(keys)!r}; only {body['reading']!r}, published "
            "to the topic naming it, belongs there")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
