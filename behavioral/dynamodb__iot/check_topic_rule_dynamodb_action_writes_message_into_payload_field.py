"""topic-rule-dynamodb-action-writes-message-into-payload-field."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-rule-dynamodb-action-writes-message-into-payload-field"
GROUP = "rule-invocation"
SERVICES = ["dynamodb", "iot"]

_LABEL = [{"Key": "sim2real", "Value": "iot-ddb-payload-field"}]
_COLUMN = "reading"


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


def _items_for(ddb, table: str, device: str) -> list[dict]:
    pages = ddb.get_paginator("query").paginate(
        TableName=table, ConsistentRead=True,
        KeyConditionExpression="device = :d",
        ExpressionAttributeValues={":d": {"S": device}})
    return [item for page in pages for item in page["Items"]]


def _deliver(data, ddb, table: str, topic: str, device: str, body: bytes,
             budget_s: float) -> list[dict]:
    """Publish body until an item for device appears; re-publishing covers rule warm-up."""
    deadline = time.monotonic() + budget_s
    sends = 0
    while sends < 12:
        data.publish(topic=topic, qos=1, payload=body)
        sends += 1
        settle = time.monotonic() + 15.0
        while time.monotonic() < min(settle, deadline):
            items = _items_for(ddb, table, device)
            if items:
                return items
            time.sleep(2.0)
        if time.monotonic() >= deadline:
            break
    raise AssertionError(f"no item for device {device!r} reached {table!r} after {sends} publishes")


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dynamoDB rule action keys each item by its hash and range templates and stores the message
    in payloadField as a map of a JSON message's attributes, or a non-JSON message's bytes in
    payloadField suffixed _raw.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/dynamodb-rule-action.html
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-ddb-payload-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "device", "AttributeType": "S"},
                              {"AttributeName": "at", "AttributeType": "N"}],
        KeySchema=[{"AttributeName": "device", "KeyType": "HASH"},
                   {"AttributeName": "at", "KeyType": "RANGE"}],
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-ddb-payload-writer-")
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

    rule = ctx.unique_name("sim2real_xsvc_ddb_payload_").replace("-", "_")
    root = f"sim2real/{rule}"
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule)))
    _create_rule(iot, rule, {
        "sql": f"SELECT * FROM '{root}/+'", "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"dynamoDB": {
            "roleArn": role_arn, "tableName": table,
            "hashKeyField": "device", "hashKeyValue": "${topic(3)}", "hashKeyType": "STRING",
            "rangeKeyField": "at", "rangeKeyValue": "${timestamp()}", "rangeKeyType": "NUMBER",
            "payloadField": _COLUMN}}],
    }, _budget_s(ctx, 120.0))

    published_ms = int(time.time() * 1000)
    json_device, raw_device = "meter-json", "meter-raw"
    message = {"celsius": 21, "unit": "C"}
    json_items = _deliver(data, ddb, table, f"{root}/{json_device}", json_device,
                          json.dumps(message).encode(), _budget_s(ctx, 180.0))
    raw = b"plain text reading 21C"
    raw_items = _deliver(data, ddb, table, f"{root}/{raw_device}", raw_device, raw,
                         _budget_s(ctx, 180.0))

    raw_column = f"{_COLUMN}_raw"
    for device, items, column in ((json_device, json_items, _COLUMN),
                                  (raw_device, raw_items, raw_column)):
        for item in items:
            assert set(item) == {"device", "at", column}, (
                f"an item for {device!r} has columns {sorted(item)!r}; expected the two key "
                f"columns and {column!r}")
            stamp = int(item["at"]["N"])
            assert stamp >= published_ms - 300_000, (
                f"range key ${{timestamp()}} for {device!r} resolved to {stamp!r}, earlier than "
                f"the publish at {published_ms!r} ms allows")

    want_map = {"celsius": {"N": "21"}, "unit": {"S": "C"}}
    for item in json_items:
        assert item[_COLUMN] == {"M": want_map}, (
            f"the JSON message was stored as {item[_COLUMN]!r}, expected the map {want_map!r}")
    for item in raw_items:
        assert item[raw_column] == {"B": raw}, (
            f"the non-JSON message was stored as {item[raw_column]!r}, expected its bytes {raw!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
