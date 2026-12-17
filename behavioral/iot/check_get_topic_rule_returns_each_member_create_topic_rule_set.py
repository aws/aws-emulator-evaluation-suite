"""get-topic-rule-returns-each-member-create-topic-rule-set."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-topic-rule-returns-each-member-create-topic-rule-set"
GROUP = "rules"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _with_role_retry(fn, attempts: int = 8):
    """Run ``fn``; a role IAM has not yet propagated to IoT is retried with backoff."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTopicRule returns every member CreateTopicRule set (SQL, description, SQL version,
    disabled flag, actions, error action) with the value given, and the tags it was created with.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-iotrule-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    rule = ctx.unique_name("sim2real_rule_").replace("-", "_")
    out_topic = f"sim2real/{rule}/forwarded"
    err_topic = f"sim2real/{rule}/errors"
    iam.put_role_policy(
        RoleName=role,
        PolicyName="republish",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "iot:Publish", "Resource": [
                f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/{out_topic}",
                f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/{err_topic}",
            ]}],
        }),
    )

    sql = f"SELECT temperature, deviceId FROM 'sim2real/{rule}/telemetry' WHERE temperature > 40"
    description = "forwards hot readings to a second topic"
    actions = [{"republish": {"roleArn": role_arn, "topic": out_topic, "qos": 1}}]
    error_action = {"republish": {"roleArn": role_arn, "topic": err_topic, "qos": 0}}
    payload = {
        "sql": sql,
        "description": description,
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": True,
        "actions": actions,
        "errorAction": error_action,
    }
    _with_role_retry(lambda: iot.create_topic_rule(
        ruleName=rule, topicRulePayload=payload, tags=f"sim2real={CHECK}&tier=gold"
    ))
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule)))

    got = iot.get_topic_rule(ruleName=rule)
    body = got["rule"]
    assert body["ruleName"] == rule, f"GetTopicRule ruleName is {body['ruleName']!r}"
    assert body["sql"] == sql, f"GetTopicRule sql is {body['sql']!r}, expected {sql!r}"
    assert body["description"] == description, f"GetTopicRule description is {body['description']!r}"
    assert body["awsIotSqlVersion"] == "2016-03-23", (
        f"GetTopicRule awsIotSqlVersion is {body['awsIotSqlVersion']!r}"
    )
    assert body["ruleDisabled"] is True, f"GetTopicRule ruleDisabled is {body['ruleDisabled']!r}"
    assert body["actions"] == actions, f"GetTopicRule actions are {body['actions']!r}, expected {actions!r}"
    assert body["errorAction"] == error_action, (
        f"GetTopicRule errorAction is {body['errorAction']!r}, expected {error_action!r}"
    )

    want_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:rule/{rule}"
    assert got["ruleArn"] == want_arn, f"GetTopicRule ruleArn has the wrong form: {got['ruleArn']!r}"
    tag_list = iot.list_tags_for_resource(resourceArn=got["ruleArn"])["tags"]
    tag_map = {t["Key"]: t["Value"] for t in tag_list}
    assert tag_map == {"sim2real": CHECK, "tier": "gold"}, f"the rule carries tags {tag_map!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
