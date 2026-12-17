"""topic-rule-dynamodb-action-operation-template-deletes-the-keyed-item."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-rule-dynamodb-action-operation-template-deletes-the-keyed-item"
GROUP = "rule-invocation"
SERVICES = ["dynamodb", "iot"]

_LABEL = [{"Key": "sim2real", "Value": "iot-ddb-operation-template"}]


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


def _read(ddb, table: str, device: str):
    key = {"device": {"S": device}}
    return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")


def _publish_until(data, topic: str, body: dict, settled, what: str, budget_s: float):
    """Publish body until settled() returns a truthy value; re-publishing covers rule warm-up."""
    deadline = time.monotonic() + budget_s
    sends = 0
    while sends < 12:
        data.publish(topic=topic, qos=1, payload=json.dumps(body).encode())
        sends += 1
        settle = time.monotonic() + 15.0
        while time.monotonic() < min(settle, deadline):
            result = settled()
            if result:
                return result
            time.sleep(2.0)
        if time.monotonic() >= deadline:
            break
    raise AssertionError(f"{what} did not happen after {sends} publishes to {topic!r}")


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
    """A dynamoDB rule action whose operation is the template ${op} inserts the item a message
    keys when op is INSERT and deletes it when op is DELETE, leaving other keys' items in place.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/dynamodb-rule-action.html
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-ddb-op-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "device", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "device", "KeyType": "HASH"}],
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-ddb-op-writer-")
    policy = "put-and-delete-item"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:DeleteItem"],
            "Resource": table_arn}]}))

    rule = ctx.unique_name("sim2real_xsvc_ddb_op_").replace("-", "_")
    topic = f"sim2real/{rule}"
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule)))
    _create_rule(iot, rule, {
        "sql": f"SELECT celsius FROM '{topic}'", "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"dynamoDB": {
            "roleArn": role_arn, "tableName": table, "operation": "${op}",
            "hashKeyField": "device", "hashKeyValue": "${device}", "hashKeyType": "STRING",
            "payloadField": "state"}}],
    }, _budget_s(ctx, 120.0))

    kept, dropped = "meter-kept", "meter-dropped"
    for device, celsius in ((kept, 18), (dropped, 25)):
        item = _publish_until(
            data, topic, {"device": device, "op": "INSERT", "celsius": celsius},
            lambda d=device: _read(ddb, table, d), f"the INSERT of {device!r}",
            _budget_s(ctx, 180.0))
        want = {"device": {"S": device}, "state": {"M": {"celsius": {"N": str(celsius)}}}}
        assert item == want, f"the INSERT message for {device!r} wrote {item!r}, expected {want!r}"

    _publish_until(
        data, topic, {"device": dropped, "op": "DELETE", "celsius": 25},
        lambda: _read(ddb, table, dropped) is None, f"the DELETE of {dropped!r}",
        _budget_s(ctx, 180.0))

    survivor = _read(ddb, table, kept)
    assert survivor == {"device": {"S": kept}, "state": {"M": {"celsius": {"N": "18"}}}}, (
        f"the DELETE keyed {dropped!r} also changed {kept!r}, which now reads {survivor!r}")
    remaining = {i["device"]["S"] for page in ddb.get_paginator("scan").paginate(
        TableName=table, ConsistentRead=True) for i in page["Items"]}
    assert remaining == {kept}, (
        f"after the DELETE the table holds devices {sorted(remaining)!r}, expected only {kept!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
