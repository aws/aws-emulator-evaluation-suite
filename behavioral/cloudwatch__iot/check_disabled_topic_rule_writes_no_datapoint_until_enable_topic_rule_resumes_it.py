"""disabled-topic-rule-writes-no-datapoint-until-enable-topic-rule-resumes-it."""
from __future__ import annotations

import json
import socket
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-topic-rule-writes-no-datapoint-until-enable-topic-rule-resumes-it"
GROUP = "rule-state"
SERVICES = ["cloudwatch", "iot"]

_METRIC_WAIT_S = 180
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


def _metric_role(ctx, iam) -> str:
    """A role IoT may assume whose inline policy allows only cloudwatch:PutMetricData."""
    name = ctx.unique_name("sim2real-xsvc-cwm-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="put-metric", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="put-metric"), "NoSuchEntity"))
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


def _values(cw, namespace: str, metric: str, start: datetime) -> list[float]:
    """Every per-minute Minimum and Maximum of ``metric`` since ``start``, flattened."""
    end = datetime.now(timezone.utc) + timedelta(minutes=5)
    resp = cw.get_metric_data(
        MetricDataQueries=[
            {"Id": f"q{stat.lower()}", "MetricStat": {
                "Metric": {"Namespace": namespace, "MetricName": metric},
                "Period": 60, "Stat": stat}}
            for stat in ("Minimum", "Maximum")],
        StartTime=start, EndTime=end)
    return [v for r in resp["MetricDataResults"] for v in r["Values"]]


def _latency(observe, budget_s: float):
    """(seconds, result) until ``observe()`` first returns something non-empty."""
    began = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - began, result
        if time.monotonic() - began > budget_s:
            raise AssertionError(f"the enabled rule recorded nothing in {budget_s:.0f}s")
        time.sleep(2)


def _absent_for(observe, latency_s: float) -> list:
    """Everything ``observe()`` returned over max(10 s, 3 x the control's latency)."""
    deadline = time.monotonic() + max(10.0, 3 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(2)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A rule created disabled runs no CloudWatch metric action while an enabled twin on the same
    topic does; after EnableTopicRule it records only messages published from then on.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_EnableTopicRule.html
    """
    iot, iam, cw = ctx.client("iot"), ctx.client("iam"), ctx.client("cloudwatch")
    data = _publisher(ctx, iot)
    start = datetime.now(timezone.utc) - timedelta(minutes=5)

    base = ctx.unique_name("sim2real-xsvc-dis-")
    namespace = f"Sim2Real/{base}"
    topic = f"sim2real/{base}/t"
    role_arn = _metric_role(ctx, iam)

    def payload(metric: str, disabled: bool) -> dict:
        return {"sql": f"SELECT reading FROM '{topic}'", "awsIotSqlVersion": "2016-03-23",
                "ruleDisabled": disabled,
                "actions": [{"cloudwatchMetric": {
                    "roleArn": role_arn, "metricNamespace": namespace, "metricName": metric,
                    "metricValue": "${reading}", "metricUnit": "Count"}}]}

    control = base.replace("-", "_") + "_on"
    gated = base.replace("-", "_") + "_off"
    _create_rule(ctx, iot, control, payload("control", False))
    _create_rule(ctx, iot, gated, payload("gated", True))
    state = iot.get_topic_rule(ruleName=gated)["rule"]["ruleDisabled"]
    assert state is True, f"GetTopicRule reports ruleDisabled={state!r} for the rule created disabled"

    before = 7.0
    data.publish(topic=topic, qos=1, payload=json.dumps({"reading": before}).encode())
    latency, seen = _latency(lambda: _values(cw, namespace, "control", start),
                             _bound(ctx, _METRIC_WAIT_S))
    assert set(seen) == {before}, f"the enabled rule recorded {seen!r}, expected only {before!r}"
    leaked = _absent_for(lambda: _values(cw, namespace, "gated", start), latency)
    assert leaked == [], f"the disabled rule recorded {leaked!r} for a message it must not run on"

    iot.enable_topic_rule(ruleName=gated)
    state = iot.get_topic_rule(ruleName=gated)["rule"]["ruleDisabled"]
    assert state is False, f"GetTopicRule reports ruleDisabled={state!r} after EnableTopicRule"

    # The enable reaches the rules engine shortly after it returns, so publish until it runs.
    after = 9.0
    deadline = time.monotonic() + _bound(ctx, _METRIC_WAIT_S)
    resumed: list[float] = []
    for _ in range(12):
        data.publish(topic=topic, qos=1, payload=json.dumps({"reading": after}).encode())
        resumed = _seen_within(lambda: _values(cw, namespace, "gated", start), 12)
        if resumed or time.monotonic() > deadline:
            break
    assert resumed, "the rule recorded nothing after EnableTopicRule"
    assert set(resumed) == {after}, (
        f"after EnableTopicRule the rule recorded {sorted(set(resumed))!r}; only {after!r} was "
        f"published after the enable, {before!r} before it")


def _seen_within(observe, seconds: float) -> list:
    """What ``observe()`` first returns non-empty within ``seconds``, else an empty list."""
    deadline = time.monotonic() + seconds
    while True:
        result = observe()
        if result or time.monotonic() > deadline:
            return result
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
