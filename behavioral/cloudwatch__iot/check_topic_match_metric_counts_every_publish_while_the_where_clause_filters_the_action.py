"""topic-match-metric-counts-every-publish-while-the-where-clause-filters-the-action."""
from __future__ import annotations

import json
import socket
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-match-metric-counts-every-publish-while-the-where-clause-filters-the-action"
GROUP = "rule-metrics"
SERVICES = ["cloudwatch", "iot"]

_METRIC_WAIT_S = 420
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


def _stats(cw, namespace: str, metric: str, start: datetime,
           dims: list | None = None) -> tuple[float, float]:
    """(Sum, SampleCount) of every datapoint of ``metric`` since ``start``."""
    end = datetime.now(timezone.utc) + timedelta(minutes=5)
    totals = []
    for stat in ("Sum", "SampleCount"):
        resp = cw.get_metric_data(
            MetricDataQueries=[{"Id": "q", "MetricStat": {
                "Metric": {"Namespace": namespace, "MetricName": metric,
                           "Dimensions": dims or []},
                "Period": 60, "Stat": stat}}],
            StartTime=start, EndTime=end)
        totals.append(sum(resp["MetricDataResults"][0]["Values"]))
    return totals[0], totals[1]


def _poll(ctx, read, done) -> tuple[float, float]:
    """The (Sum, SampleCount) ``read()`` returns once ``done`` holds for it, or at the deadline."""
    deadline = time.monotonic() + _bound(ctx, _METRIC_WAIT_S)
    while True:
        got = read()
        if done(got) or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:metrics", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AWS/IoT TopicMatch for a rule counts every message on its topic, while the rule's action
    runs only for the messages its WHERE clause selects.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/metrics_dimensions.html
    """
    iot, iam, cw = ctx.client("iot"), ctx.client("iam"), ctx.client("cloudwatch")
    data = _publisher(ctx, iot)
    start = datetime.now(timezone.utc) - timedelta(minutes=5)

    base = ctx.unique_name("sim2real-xsvc-tm-")
    namespace = f"Sim2Real/{base}"
    rule = base.replace("-", "_")
    role_arn = _metric_role(ctx, iam)
    _create_rule(ctx, iot, rule, {
        "sql": f"SELECT reading FROM 'sim2real/{base}/t' WHERE reading > 10",
        "awsIotSqlVersion": "2016-03-23", "ruleDisabled": False,
        "actions": [{"cloudwatchMetric": {
            "roleArn": role_arn, "metricNamespace": namespace, "metricName": "selected",
            "metricValue": "${reading}", "metricUnit": "Count"}}]})

    readings = [20, 3, 30, 1, 7]
    for reading in readings:
        data.publish(topic=f"sim2real/{base}/t", qos=1,
                     payload=json.dumps({"reading": reading}).encode())
    chosen = [r for r in readings if r > 10]

    want_action = (float(sum(chosen)), float(len(chosen)))
    action = _poll(ctx, lambda: _stats(cw, namespace, "selected", start),
                   lambda got: got == want_action)
    assert action == want_action, (
        f"the action recorded (Sum, SampleCount) {action!r}; the readings above 10 give "
        f"{want_action!r}")

    dims = [{"Name": "RuleName", "Value": rule}]
    matched = _poll(ctx, lambda: _stats(cw, "AWS/IoT", "TopicMatch", start, dims),
                    lambda got: got[0] >= len(readings))[0]
    assert matched == float(len(readings)), (
        f"TopicMatch for the rule sums to {matched!r} over {len(readings)} messages published on "
        f"its topic, {len(chosen)} of which passed the WHERE clause")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
