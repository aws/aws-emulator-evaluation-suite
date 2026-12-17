"""metric-rule-action-with-a-role-iot-cannot-assume-rejected-while-its-trusted-twin-records."""
from __future__ import annotations

import json
import socket
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-rule-action-with-a-role-iot-cannot-assume-rejected-while-its-trusted-twin-records"
GROUP = "rule-permissions"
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


def _metric_role(ctx, iam, service: str) -> str:
    """A role trusting ``service`` whose inline policy allows only cloudwatch:PutMetricData."""
    name = ctx.unique_name("sim2real-xsvc-cwm-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service},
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"CreateTopicRule was expected to be refused but returned {out!r}")


def _rule_names(iot) -> set[str]:
    names: set[str] = set()
    for page in iot.get_paginator("list_topic_rules").paginate():
        names.update(r["ruleName"] for r in page["rules"])
    return names


def _stats(cw, namespace: str, metric: str, start: datetime) -> tuple[float, float]:
    """(Sum, SampleCount) of every datapoint of ``metric`` since ``start``."""
    end = datetime.now(timezone.utc) + timedelta(minutes=5)
    totals = []
    for stat in ("Sum", "SampleCount"):
        resp = cw.get_metric_data(
            MetricDataQueries=[{"Id": "q", "MetricStat": {
                "Metric": {"Namespace": namespace, "MetricName": metric},
                "Period": 60, "Stat": stat}}],
            StartTime=start, EndTime=end)
        totals.append(sum(resp["MetricDataResults"][0]["Values"]))
    return totals[0], totals[1]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CreateTopicRule refuses a cloudwatchMetric action whose role trusts another service and
    creates no rule; the same rule with a role trusting IoT is created and records the datapoint.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-create-role.html
    """
    iot, iam, cw = ctx.client("iot"), ctx.client("iam"), ctx.client("cloudwatch")
    data = _publisher(ctx, iot)
    start = datetime.now(timezone.utc) - timedelta(minutes=5)

    base = ctx.unique_name("sim2real-xsvc-trs-")
    namespace = f"Sim2Real/{base}"
    topic = f"sim2real/{base}/t"
    trusted = _metric_role(ctx, iam, "iot.amazonaws.com")
    untrusted = _metric_role(ctx, iam, "lambda.amazonaws.com")

    def payload(role_arn: str, metric: str) -> dict:
        return {"sql": f"SELECT reading FROM '{topic}'", "awsIotSqlVersion": "2016-03-23",
                "ruleDisabled": False,
                "actions": [{"cloudwatchMetric": {
                    "roleArn": role_arn, "metricNamespace": namespace, "metricName": metric,
                    "metricValue": "${reading}", "metricUnit": "Count"}}]}

    twin = base.replace("-", "_") + "_ok"
    refused = base.replace("-", "_") + "_no"
    _create_rule(ctx, iot, twin, payload(trusted, "trusted"))

    got = _refusal(lambda: iot.create_topic_rule(
        ruleName=refused, topicRulePayload=payload(untrusted, "untrusted"),
        tags="sim2real=" + CHECK))
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=refused),
                             "ResourceNotFoundException"))
    code, message = got
    assert code == "InvalidRequestException", (
        f"CreateTopicRule with an untrusted role answered code {code!r}, expected "
        f"'InvalidRequestException'")
    head = "AWS IoT (iot.amazonaws.com) is unable to assume role (sts:AssumeRole) on resource: "
    assert message.startswith(head) and message.endswith("please try again in a few seconds."), (
        f"the refusal message {message!r} does not state that IoT cannot assume the role")
    assert untrusted in message, "the refusal message does not name the role IoT cannot assume"

    names = _rule_names(iot)
    assert twin in names, "the rule with the trusted role is missing from ListTopicRules"
    assert refused not in names, "ListTopicRules lists the rule whose create was refused"

    data.publish(topic=topic, qos=1, payload=json.dumps({"reading": 11}).encode())
    deadline = time.monotonic() + _bound(ctx, _METRIC_WAIT_S)
    recorded = _stats(cw, namespace, "trusted", start)
    while recorded != (11.0, 1.0) and time.monotonic() < deadline:
        time.sleep(2)
        recorded = _stats(cw, namespace, "trusted", start)
    assert recorded == (11.0, 1.0), (
        f"the trusted rule recorded (Sum, SampleCount) {recorded!r} for one message of reading 11")
    stray = _stats(cw, namespace, "untrusted", start)
    assert stray == (0.0, 0.0), f"the refused rule's metric holds {stray!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
