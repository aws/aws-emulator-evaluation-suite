"""dynamodbv2-rule-with-role-iot-cannot-assume-rejected."""
from __future__ import annotations

import json
import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "dynamodbv2-rule-with-role-iot-cannot-assume-rejected"
GROUP = "rule-action-role"
SERVICES = ["dynamodb", "iot"]

_LABEL = "dynamodbv2-assumable-role"


def _wait_cap(ctx, cap_s: float) -> float:
    """cap_s, or less when the run has less time left."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30.0))


def _gone_ok(undo, *codes: str):
    """Cleanup calling undo(); only the given not-found codes mean it is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) fn is refused with; fn succeeding is a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


_UNASSUMABLE_HEAD = "AWS IoT (iot.amazonaws.com) is unable to assume role (sts:AssumeRole) on resource: "
_UNASSUMABLE_TAIL = ".  If the role was just created or updated, please try again in a few seconds."


def _unassumable(code: str, message: str) -> bool:
    """True for the refusal naming a role IoT cannot assume; the role ARN sits between the parts."""
    return (code == "InvalidRequestException" and message.startswith(_UNASSUMABLE_HEAD)
            and message.endswith(_UNASSUMABLE_TAIL))


def _accept_rule(ctx, iot, name: str, payload: dict) -> None:
    """Create the rule, waiting out the role's trust propagating to IoT: at most 10 tries."""
    pause = 2.0
    deadline = time.monotonic() + _wait_cap(ctx, 120.0)
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=name, topicRulePayload=payload, tags=f"sim2real={_LABEL}")
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if not _unassumable(err["Code"], err.get("Message", "")):
                raise
            if attempt == 9 or time.monotonic() + pause > deadline:
                raise AssertionError(f"IoT never accepted a role trusting it: {err!r}") from exc
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)


def _rule_names(iot) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        page = iot.list_topic_rules(**({"nextToken": token} if token else {}))
        names.update(r["ruleName"] for r in page.get("rules", []))
        token = page.get("nextToken")
        if not token:
            return names


def _published_item(ctx, data, ddb, table: str, topic: str, pk: str) -> dict:
    """Publish {"pk": pk} until the table holds that item; return it."""
    body = json.dumps({"pk": pk, "origin": topic}).encode()
    deadline = time.monotonic() + _wait_cap(ctx, 150.0)
    while True:
        data.publish(topic=topic, qos=1, payload=body)
        for _ in range(3):
            got = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True)
            if "Item" in got:
                return got["Item"]
            time.sleep(1.0)
        if time.monotonic() > deadline:
            raise AssertionError(f"no item with pk {pk!r} reached the table from topic {topic!r}")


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


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateTopicRule refuses a dynamoDBv2 action whose role IoT cannot assume and keeps no rule;
    once the role trusts IoT the identical rule is accepted and writes published messages.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/dynamodb-v2-rule-action.html
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-iotassume-")
    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )

    def _drop_table() -> None:
        _gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException")()
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ctx.on_cleanup(_drop_table)
    table_arn = created["TableDescription"]["TableArn"]
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    grant = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]})

    def _role(prefix: str, trusted: str) -> tuple[str, str]:
        name = ctx.unique_name(prefix)
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(trusted),
                              Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
        ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
        iam.put_role_policy(RoleName=name, PolicyName="put-into-table", PolicyDocument=grant)
        ctx.on_cleanup(_gone_ok(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="put-into-table"),
            "NoSuchEntity"))
        return name, arn

    _, iot_role_arn = _role("sim2real-xsvc-iotok-", "iot.amazonaws.com")
    other_role, other_role_arn = _role("sim2real-xsvc-iotno-", "lambda.amazonaws.com")

    def _payload(topic: str, role_arn: str) -> dict:
        return {
            "sql": f"SELECT pk, origin FROM '{topic}'",
            "awsIotSqlVersion": "2016-03-23",
            "ruleDisabled": False,
            "actions": [{"dynamoDBv2": {"roleArn": role_arn, "putItem": {"tableName": table}}}],
        }

    run_id = uuid.uuid4().hex[:12]
    control_rule = f"sim2real_iotok_{run_id}"
    control_topic = f"sim2real/iotok/{run_id}"
    _accept_rule(ctx, iot, control_rule, _payload(control_topic, iot_role_arn))
    ctx.on_cleanup(_gone_ok(lambda: _delete_topic_rule_checked(iot, ruleName=control_rule),
                            "ResourceNotFoundException"))

    # The twin role, created beside the control, is still refused: IoT is not in its trust policy.
    refused_rule = f"sim2real_iotno_{run_id}"
    refused_topic = f"sim2real/iotno/{run_id}"
    ctx.on_cleanup(_gone_ok(lambda: _delete_topic_rule_checked(iot, ruleName=refused_rule),
                            "ResourceNotFoundException"))
    got = _refusal(lambda: iot.create_topic_rule(
        ruleName=refused_rule, topicRulePayload=_payload(refused_topic, other_role_arn)))
    assert _unassumable(*got), (
        f"a dynamoDBv2 action naming a role that trusts only Lambda answered code {got[0]!r}, "
        f"message head {got[1][:len(_UNASSUMABLE_HEAD)]!r}, tail {got[1][-len(_UNASSUMABLE_TAIL):]!r}")

    names = _rule_names(iot)
    assert control_rule in names, f"the accepted rule is missing from ListTopicRules ({len(names)} rules)"
    assert refused_rule not in names, "the refused rule is listed by ListTopicRules"

    control_item = _published_item(ctx, data, ddb, table, control_topic, f"ok-{run_id}")
    assert control_item.get("origin") == {"S": control_topic}, (
        f"the accepted rule wrote {control_item!r}, expected origin {control_topic!r}")

    iam.update_assume_role_policy(RoleName=other_role, PolicyDocument=_trust("iot.amazonaws.com"))
    _accept_rule(ctx, iot, refused_rule, _payload(refused_topic, other_role_arn))

    repaired = iot.get_topic_rule(ruleName=refused_rule)["rule"]
    assert repaired["actions"] == [
        {"dynamoDBv2": {"roleArn": other_role_arn, "putItem": {"tableName": table}}}], (
        f"the re-created rule reads back actions {repaired['actions']!r}")
    item = _published_item(ctx, data, ddb, table, refused_topic, f"fixed-{run_id}")
    assert item == {"pk": {"S": f"fixed-{run_id}"}, "origin": {"S": refused_topic}}, (
        f"the rule accepted after the trust fix wrote {item!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
