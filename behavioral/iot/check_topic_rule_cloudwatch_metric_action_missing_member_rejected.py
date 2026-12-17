"""topic-rule-cloudwatch-metric-action-missing-member-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-rule-cloudwatch-metric-action-missing-member-rejected"
GROUP = "rules-engine"
SERVICES = ["iot"]

_REQUIRED = ("metricName", "metricNamespace", "metricUnit", "metricValue", "roleArn")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _payload(action: dict, topic: str) -> dict:
    return {
        "sql": f"SELECT temperature FROM '{topic}'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"cloudwatchMetric": action}],
    }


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
    """A CloudWatch metric rule action missing any of its five required members is refused and no
    rule exists (GetTopicRule denies it, ListTopicRules omits it); the same rule with all five is
    created, reads back with each value and is listed.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/cloudwatch-metrics-rule-action.html
    """
    iam = ctx.client("iam")
    iot = ctx.client("iot")
    raw_iot = ctx.client("iot", config=Config(parameter_validation=False))

    role_name = ctx.unique_name("sim2real-iotcwm-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="put-metric",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="put-metric"), "NoSuchEntity"))

    topic = f"sim2real/{role_name}/telemetry"
    full = {
        "metricName": "Temperature",
        "metricNamespace": "Sim2realDevices",
        "metricUnit": "Count",
        "metricValue": "${temperature}",
        "roleArn": role_arn,
    }

    refused: dict[str, str] = {}
    for member in _REQUIRED:
        rule = ctx.unique_name(f"sim2real_cwm_no_{member}_").replace("-", "_")
        refused[member] = rule
        partial = {k: v for k, v in full.items() if k != member}
        ctx.on_cleanup(_teardown(lambda r=rule: _delete_topic_rule_checked(iot, ruleName=r), "ResourceNotFoundException"))
        got = _refusal(lambda r=rule, p=partial: raw_iot.create_topic_rule(
            ruleName=r, topicRulePayload=_payload(p, topic), tags="sim2real=topic-rule"))
        want = ("InvalidRequestException",
                f"1 validation error detected: Value null at 'topicRulePayload.actions.1.member."
                f"cloudwatchMetric.{member}' failed to satisfy constraint: Member must not be null")
        assert got == want, f"omitting {member}: expected {want!r}, got {got!r}"
        absent = _refusal(lambda r=rule: iot.get_topic_rule(ruleName=r))
        want_absent = ("UnauthorizedException", f"Access to topic rule '{rule}' was denied")
        assert absent == want_absent, (
            f"after the refused create without {member}, GetTopicRule answered {absent!r}, "
            f"expected {want_absent!r}")

    rule = ctx.unique_name("sim2real_cwm_full_").replace("-", "_")
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule), "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=rule, topicRulePayload=_payload(full, topic),
                                  tags="sim2real=topic-rule")
            break
        except ClientError as exc:
            # A fresh role may not be assumable by iot.amazonaws.com until IAM propagates it.
            msg = exc.response["Error"]["Message"]
            if not msg.startswith("AWS IoT (iot.amazonaws.com) is unable to assume role"):
                raise
            time.sleep(min(2 ** attempt, 10))
    else:
        raise AssertionError("the role never became assumable by iot.amazonaws.com in 10 attempts")

    actions = iot.get_topic_rule(ruleName=rule)["rule"]["actions"]
    assert len(actions) == 1 and set(actions[0]) == {"cloudwatchMetric"}, (
        f"the complete rule read back with actions {actions!r}, expected one cloudwatchMetric")
    stored = actions[0]["cloudwatchMetric"]
    assert stored == full, (
        f"the stored cloudwatchMetric action has members {sorted(stored)!r}; "
        f"mismatched values: {sorted(k for k in full if stored.get(k) != full[k])!r}")

    # The listing answers without an auth-family code: it holds the created rule, none refused.
    listed = {r["ruleName"] for page in iot.get_paginator("list_topic_rules").paginate()
              for r in page["rules"]}
    assert rule in listed, "ListTopicRules does not list the rule created with all five members"
    leaked = sorted(m for m, r in refused.items() if r in listed)
    assert not leaked, f"ListTopicRules lists the refused rules missing {leaked!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
