"""alarm-rule-action-sets-the-state-and-reason-each-message-carries."""
from __future__ import annotations

import json
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-rule-action-sets-the-state-and-reason-each-message-carries"
GROUP = "rule-actions"
SERVICES = ["cloudwatch", "iot"]

_HISTORY_WAIT_S = 180
_RULE_CREATE_S = 90


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bound(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(1.0, min(seconds, left - 30))


def _publisher(ctx, iot):
    """An iot-data client on the published ATS data host, once that name resolves."""
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    deadline = time.monotonic() + _bound(ctx, 60)
    while True:
        try:
            socket.getaddrinfo(*ctx.endpoint_host(host, 443))
            break
        except OSError as exc:
            if time.monotonic() > deadline:
                raise AssertionError(f"data host {host!r} did not resolve: {exc!r}") from exc
            time.sleep(2)
    return ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))


def _alarm_role(ctx, iam, alarm_arn: str) -> str:
    """A role IoT may assume whose inline policy allows cloudwatch:SetAlarmState on one alarm."""
    name = ctx.unique_name("sim2real-xsvc-cwa-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "cloudwatch:SetAlarmState", "Resource": alarm_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="set-alarm", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="set-alarm"), "NoSuchEntity"))
    return arn


def _create_rule(ctx, iot, name: str, payload: dict) -> None:
    """CreateTopicRule, retried while the new role is not yet assumable by IoT."""
    deadline = time.monotonic() + _bound(ctx, _RULE_CREATE_S)
    pause = 1.0
    for _ in range(10):
        try:
            iot.create_topic_rule(ruleName=name, topicRulePayload=payload,
                                  tags="sim2real=" + CHECK)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or (
                    time.monotonic() > deadline):
                raise
            # IAM propagation: a new role is not assumable by IoT for some seconds.
            time.sleep(pause)
            pause *= 1.4
    else:
        raise AssertionError(f"rule {name!r} was never created")
    ctx.on_cleanup(_teardown(lambda: iot.delete_topic_rule(ruleName=name),
                             "ResourceNotFoundException"))


def _transitions(cw, alarm: str) -> list[tuple[str, str]]:
    """Every (stateValue, stateReason) the alarm's StateUpdate history moved it to."""
    out = []
    for page in cw.get_paginator("describe_alarm_history").paginate(
            AlarmName=alarm, HistoryItemType="StateUpdate"):
        for item in page["AlarmHistoryItems"]:
            new = json.loads(item["HistoryData"])["newState"]
            out.append((new["stateValue"], new["stateReason"]))
    return out


def _wait_for(ctx, cw, alarm: str, entry: tuple[str, str]) -> list[tuple[str, str]]:
    deadline = time.monotonic() + _bound(ctx, _HISTORY_WAIT_S)
    while True:
        seen = _transitions(cw, alarm)
        if entry in seen or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A cloudwatchAlarm rule action takes stateValue and stateReason from each message's
    substitution templates, so the alarm's history shows each state and reason in turn.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/cloudwatch-alarms-rule-action.html
    """
    iot, iam, cw = ctx.client("iot"), ctx.client("iam"), ctx.client("cloudwatch")
    data = _publisher(ctx, iot)

    base = ctx.unique_name("sim2real-xsvc-alm-")
    alarm = base
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace=f"Sim2Real/{base}", MetricName="unused", Statistic="Sum",
        Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))
    alarm_arn = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["AlarmArn"]

    role_arn = _alarm_role(ctx, iam, alarm_arn)
    topic = f"sim2real/{base}/t"
    _create_rule(ctx, iot, base.replace("-", "_"), {
        "sql": f"SELECT state, note FROM '{topic}'", "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"cloudwatchAlarm": {
            "roleArn": role_arn, "alarmName": alarm, "stateValue": "${state}",
            "stateReason": "${note}"}}]})

    raised = ("ALARM", f"reading over limit {base[-6:]}")
    data.publish(topic=topic, qos=1,
                 payload=json.dumps({"state": raised[0], "note": raised[1]}).encode())
    seen = _wait_for(ctx, cw, alarm, raised)
    assert raised in seen, f"the alarm history never moved to {raised!r}; it holds {seen!r}"

    cleared = ("OK", f"reading back in range {base[-6:]}")
    data.publish(topic=topic, qos=1,
                 payload=json.dumps({"state": cleared[0], "note": cleared[1]}).encode())
    seen = _wait_for(ctx, cw, alarm, cleared)
    assert cleared in seen, f"the alarm history never moved to {cleared!r}; it holds {seen!r}"
    from_rule = [t for t in seen if t[1].endswith(base[-6:])]
    assert sorted(from_rule) == sorted([raised, cleared]), (
        f"the rule moved the alarm through {from_rule!r}, expected exactly {[raised, cleared]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
