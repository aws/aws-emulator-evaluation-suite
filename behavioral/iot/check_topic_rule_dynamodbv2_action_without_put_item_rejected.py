"""topic-rule-dynamodbv2-action-without-put-item-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-rule-dynamodbv2-action-without-put-item-rejected"
GROUP = "rule-action-validation"
SERVICES = ["iot"]

_TAG = [{"Key": "sim2real", "Value": "iot-ddbv2-put-item-required"}]


def _time_cap(ctx, wanted_s: float) -> float:
    """wanted_s, or less when the runner has less than that left (minus a margin)."""
    remaining = ctx.time_left()
    return wanted_s if remaining is None else max(1.0, min(wanted_s, remaining - 20.0))


def _teardown(undo, *not_found: str):
    """Cleanup that runs undo(); returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the refused call; an accepted call fails the check."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused but was accepted: {accepted!r}")


def _drop_role(iam, role: str, inline: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=inline), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _rule_body(topic: str, action: dict) -> dict:
    # Disabled: the check grades what CreateTopicRule accepts, not what the rule later writes.
    return {"sql": f"SELECT temp FROM '{topic}'", "awsIotSqlVersion": "2016-03-23",
            "ruleDisabled": True, "actions": [{"dynamoDBv2": action}]}


def _create_when_role_visible(iot, rule: str, body: dict, limit_s: float) -> None:
    """CreateTopicRule, retried a bounded number of times while IoT cannot yet see the new role."""
    stop = time.monotonic() + limit_s
    pause = 1.0
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=rule, topicRulePayload=body, tags="sim2real=iot")
            return
        except ClientError as exc:
            last = attempt == 9 or time.monotonic() + pause > stop
            if exc.response["Error"]["Code"] != "InvalidRequestException" or last:
                raise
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
    """A dynamoDBv2 rule action must carry a putItem object naming the table: without it
    CreateTopicRule is refused and no rule exists, while the same action with putItem is stored.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/dynamodb-v2-rule-action.html
    """
    iot = ctx.client("iot")
    raw_iot = ctx.client("iot", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-ddbv2-putitem-role-")
    inline = "write-one-table"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, inline))
    table = ctx.unique_name("sim2real-ddbv2-target-")
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}"
    iam.put_role_policy(RoleName=role, PolicyName=inline, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]}))

    rule = ctx.unique_name("sim2real_ddbv2_putitem_").replace("-", "_")
    topic = f"sim2real/{rule}/telemetry"
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule)))

    refused = _refusal(lambda: raw_iot.create_topic_rule(
        ruleName=rule, topicRulePayload=_rule_body(topic, {"roleArn": role_arn})))
    assert refused == ("InvalidRequestException", "1 validation error detected: Value null at "
                       "'topicRulePayload.actions.1.member.dynamoDBv2.putItem' failed to "
                       "satisfy constraint: Member must not be null"), (
        f"a dynamoDBv2 action with a role but no putItem was answered {refused!r}")

    code, text = _refusal(lambda: iot.get_topic_rule(ruleName=rule))
    assert code == "UnauthorizedException" and text.startswith("Access to topic rule '") and (
        text.endswith("' was denied")) and rule in text, (
        f"GetTopicRule after the refused create answered {(code, text)!r}, not the missing-rule "
        "refusal")

    good = {"roleArn": role_arn, "putItem": {"tableName": table}}
    _create_when_role_visible(iot, rule, _rule_body(topic, good), _time_cap(ctx, 120.0))

    stored = iot.get_topic_rule(ruleName=rule)["rule"]
    assert stored["actions"] == [{"dynamoDBv2": good}], (
        f"the stored rule holds actions {stored['actions']!r}; expected exactly the dynamoDBv2 "
        f"action with putItem naming {table!r}")
    assert stored["ruleDisabled"] is True, (
        f"the rule was created disabled but reads ruleDisabled={stored['ruleDisabled']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
