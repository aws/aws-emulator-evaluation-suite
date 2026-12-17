"""topic-rule-dynamodbv2-put-item-without-table-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-rule-dynamodbv2-put-item-without-table-name-rejected"
GROUP = "rule-action-validation"
SERVICES = ["iot"]

_MARK = [{"Key": "sim2real", "Value": "iot-ddbv2-table-name-required"}]


def _seconds_left(ctx, ceiling_s: float) -> float:
    """ceiling_s, shortened to what the runner still allows, keeping a margin for teardown."""
    rest = ctx.time_left()
    return ceiling_s if rest is None else max(1.0, min(ceiling_s, rest - 20.0))


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: a delete failing for any reason but not-found raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denied(request) -> tuple[str, str]:
    """The code and message a refused request carries; an accepted one is a failure."""
    try:
        reply = request()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a successful reply {reply!r}")


def _retire_role(iam, name: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _payload(topic: str, put_item: dict, role_arn: str) -> dict:
    # Left disabled so the rule never acts; only the create-time validation is graded.
    return {"sql": f"SELECT * FROM '{topic}'", "awsIotSqlVersion": "2016-03-23",
            "ruleDisabled": True,
            "actions": [{"dynamoDBv2": {"roleArn": role_arn, "putItem": put_item}}]}


def _store_rule(iot, rule: str, payload: dict, window_s: float) -> None:
    """CreateTopicRule, retried (at most 10 times) while the fresh role is not yet visible."""
    give_up = time.monotonic() + window_s
    delay = 1.0
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=rule, topicRulePayload=payload)
            return
        except ClientError as exc:
            final = attempt == 9 or time.monotonic() + delay > give_up
            if exc.response["Error"]["Code"] != "InvalidRequestException" or final:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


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
    """The putItem object of a dynamoDBv2 action must name its table: an empty putItem is refused
    and leaves no rule, and a putItem with a ${topic()} tableName template is stored verbatim.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/dynamodb-v2-rule-action.html
    """
    iot = ctx.client("iot")
    lax_iot = ctx.client("iot", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-ddbv2-tablename-role-")
    policy = "put-into-prefixed-tables"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_MARK)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _retire_role(iam, role, policy))
    prefix = ctx.unique_name("sim2real-ddbv2-tn-")
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:PutItem",
            "Resource": f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{prefix}*"}]}))

    rule = ctx.unique_name("sim2real_ddbv2_tablename_").replace("-", "_")
    topic = f"{prefix}/readings"
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule)))

    got = _denied(lambda: lax_iot.create_topic_rule(
        ruleName=rule, topicRulePayload=_payload(topic, {}, role_arn)))
    assert got == ("InvalidRequestException", "1 validation error detected: Value null at "
                   "'topicRulePayload.actions.1.member.dynamoDBv2.putItem.tableName' failed to "
                   "satisfy constraint: Member must not be null"), (
        f"a dynamoDBv2 action whose putItem names no table was answered {got!r}")

    code, text = _denied(lambda: iot.get_topic_rule(ruleName=rule))
    assert code == "UnauthorizedException" and text.startswith("Access to topic rule '") and (
        text.endswith("' was denied")) and rule in text, (
        f"after the refusal GetTopicRule answered {(code, text)!r} instead of the missing-rule "
        "refusal")

    templated = {"tableName": "${topic(1)}"}
    _store_rule(iot, rule, _payload(topic, templated, role_arn), _seconds_left(ctx, 120.0))

    actions = iot.get_topic_rule(ruleName=rule)["rule"]["actions"]
    expected = [{"dynamoDBv2": {"roleArn": role_arn, "putItem": templated}}]
    assert actions == expected, (
        f"the stored rule holds {actions!r}; expected {expected!r} with the template unexpanded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
