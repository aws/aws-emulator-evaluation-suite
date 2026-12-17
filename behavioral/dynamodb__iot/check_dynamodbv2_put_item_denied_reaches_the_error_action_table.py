"""dynamodbv2-put-item-denied-reaches-the-error-action-table."""
from __future__ import annotations

import base64
import json
import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "dynamodbv2-put-item-denied-reaches-the-error-action-table"
GROUP = "rule-action-role"
SERVICES = ["dynamodb", "iot"]

_LABEL = "dynamodbv2-error-action"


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


def _new_table(ctx, ddb, key: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-ioterr-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
        KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )

    def _drop() -> None:
        _gone_ok(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ctx.on_cleanup(_drop)
    return name


def _poll_item(ctx, ddb, publish, table: str, key: dict, what: str) -> dict:
    """Publish, then read the key a few times; repeat until it is there or the wait ends."""
    deadline = time.monotonic() + _wait_cap(ctx, 150.0)
    while True:
        publish()
        for _ in range(3):
            got = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
            if "Item" in got:
                return got["Item"]
            time.sleep(1.0)
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: nothing arrived under {key!r}")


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
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dynamoDBv2 action whose role may not PutItem on its table writes nothing there; the rule's
    error action records the failure with the payload, and after the grant the same payload lands.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/rule-error-handling.html
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    target = _new_table(ctx, ddb, "pk")
    errors = _new_table(ctx, ddb, "base64OriginalPayload")
    for name in (target, errors):
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arns = {n: ddb.describe_table(TableName=n)["Table"]["TableArn"] for n in (target, errors)}

    role = ctx.unique_name("sim2real-xsvc-ioterr-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
             "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    def _grant(*tables: str) -> None:
        iam.put_role_policy(RoleName=role, PolicyName="rule-writes", PolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": "dynamodb:PutItem",
                 "Resource": [arns[t] for t in tables]}]}))

    _grant(errors)
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=role, PolicyName="rule-writes"),
                            "NoSuchEntity"))

    run_id = uuid.uuid4().hex[:12]
    rule = f"sim2real_ioterr_{run_id}"
    topic = f"sim2real/ioterr/{run_id}"
    payload = {
        "sql": f"SELECT * FROM '{topic}'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"dynamoDBv2": {"roleArn": role_arn, "putItem": {"tableName": target}}}],
        "errorAction": {"dynamoDBv2": {"roleArn": role_arn, "putItem": {"tableName": errors}}},
    }
    pause = 2.0
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=rule, topicRulePayload=payload, tags=f"sim2real={_LABEL}")
            break
        except ClientError as exc:
            # A just-created role reaches IoT after a short propagation delay; only that refusal waits.
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidRequestException"
                    and "is unable to assume role" in err.get("Message", "")):
                raise
            if attempt == 9:
                raise AssertionError(
                    "CreateTopicRule still could not assume a role trusting iot.amazonaws.com "
                    "after 10 tries spaced by backoff") from exc
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    ctx.on_cleanup(_gone_ok(lambda: _delete_topic_rule_checked(iot, ruleName=rule),
                            "ResourceNotFoundException"))

    marker = f"m-{run_id}"
    body = json.dumps({"pk": marker, "reading": 7}, separators=(",", ":")).encode()
    encoded = base64.b64encode(body).decode()

    def publish() -> None:
        data.publish(topic=topic, qos=1, payload=body)

    report = _poll_item(ctx, ddb, publish, errors, {"base64OriginalPayload": {"S": encoded}},
                        "the error action never recorded the denied write")
    assert report.get("ruleName") == {"S": rule}, f"error record ruleName is {report.get('ruleName')!r}"
    assert report.get("topic") == {"S": topic}, f"error record topic is {report.get('topic')!r}"
    failures = report.get("failures", {}).get("L")
    assert isinstance(failures, list) and len(failures) == 1, (
        f"error record holds failures {report.get('failures')!r}, expected exactly one")
    failed = failures[0].get("M", {})
    assert (failed.get("failedAction"), failed.get("failedResource")) == (
        {"S": "DynamoDBv2Action"}, {"S": target}), (
        f"the failure names action {failed.get('failedAction')!r} on {failed.get('failedResource')!r}")

    held = ddb.get_item(TableName=target, Key={"pk": {"S": marker}}, ConsistentRead=True)
    assert "Item" not in held, f"the denied action still wrote {held['Item']!r} into the table"

    # Every publish so far was denied: the table must still be empty just before the grant.
    late = ddb.scan(TableName=target, ConsistentRead=True)
    assert late.get("Items") == [], (
        f"the denied action wrote {len(late.get('Items', []))} item(s) into the table before the grant")

    _grant(errors, target)
    item = _poll_item(ctx, ddb, publish, target, {"pk": {"S": marker}},
                      "the same payload never landed once PutItem was granted on the table")
    assert item == {"pk": {"S": marker}, "reading": {"N": "7"}}, f"the granted write stored {item!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
