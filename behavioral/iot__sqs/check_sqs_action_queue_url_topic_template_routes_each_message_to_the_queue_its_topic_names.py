"""sqs-action-queue-url-topic-template-routes-each-message-to-the-queue-its-topic-names."""
from __future__ import annotations

import json
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-action-queue-url-topic-template-routes-each-message-to-the-queue-its-topic-names"
GROUP = "rule-actions"
SERVICES = ["iot", "sqs"]

_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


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


def _queue(ctx, sqs, label: str) -> dict:
    name = ctx.unique_name(f"sim2real-xsvc-route-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"name": name, "url": url, "arn": arn}


def _rules_role(ctx, iam, queue_arns: list[str]) -> str:
    """A role IoT may assume that sends only to the listed queues."""
    name = ctx.unique_name("sim2real-xsvc-route-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}]}
    iam.put_role_policy(RoleName=name, PolicyName="route", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="route"),
                             "NoSuchEntity"))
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


def _put_rule(ctx, iot, rule: str, payload: dict) -> None:
    """CreateTopicRule, retried a bounded number of times while the new role cannot be assumed."""
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=rule, topicRulePayload=payload, tags=f"sim2real={CHECK}")
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or "assume" not in err.get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule),
                             "ResourceNotFoundException"))


def _publisher(ctx, iot):
    """iot-data on the ATS data host the account publishes, waiting for its DNS name."""
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    deadline = time.monotonic() + 180
    while True:
        try:
            socket.getaddrinfo(*ctx.endpoint_host(host, 443))
            return ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))
        except OSError as exc:
            if time.monotonic() > deadline:
                raise AssertionError(f"the published data host never resolved: {exc!r}") from exc
            time.sleep(2)


def _collect(sqs, url: str, want: int, budget_s: float) -> list[dict]:
    """Parsed bodies read from ``url`` until ``want`` arrived and a further read is empty."""
    seen: list[dict] = []
    deadline = time.monotonic() + budget_s
    while True:
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                    WaitTimeSeconds=2).get("Messages", [])
        for m in batch:
            seen.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if len(seen) >= want and not batch:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"only {seen!r} reached the queue in {budget_s}s; wanted {want}")


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A ${topic(n)} substitution template in an SQS action's queueUrl resolves per message, so one
    rule delivers each message only to the queue its own topic level names.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/sqs-rule-action.html
    """
    iot, sqs, iam = ctx.client("iot"), ctx.client("sqs"), ctx.client("iam")

    north = _queue(ctx, sqs, "n")
    south = _queue(ctx, sqs, "s")
    role_arn = _rules_role(ctx, iam, [north["arn"], south["arn"]])

    # The template replaces the queue name, the last path segment of the URL SQS returned.
    url_prefix, _, last = north["url"].rpartition("/")
    assert last == north["name"], f"queue URL {north['url']!r} does not end in its name {north['name']!r}"
    _, _, south_last = south["url"].rpartition("/")
    assert south["url"] == f"{url_prefix}/{south_last}", (
        f"the two queues' URLs differ before their names: {north['url']!r} vs {south['url']!r}")

    base = ctx.unique_name("sim2real-xsvc-route-")
    root = f"sim2real/{base}"
    rule = base.replace("-", "_")
    _put_rule(ctx, iot, rule, {
        "sql": f"SELECT * FROM '{root}/+'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"sqs": {"queueUrl": url_prefix + "/${topic(3)}", "roleArn": role_arn,
                             "useBase64": False}}],
    })

    data = _publisher(ctx, iot)
    data.publish(topic=f"{root}/{north['name']}", qos=1, payload=json.dumps({"for": "north"}).encode())
    data.publish(topic=f"{root}/{south['name']}", qos=1, payload=json.dumps({"for": "south"}).encode())
    data.publish(topic=f"{root}/{north['name']}", qos=1, payload=json.dumps({"for": "north2"}).encode())

    got_north = _collect(sqs, north["url"], 2, 180)
    got_south = _collect(sqs, south["url"], 1, 180)
    assert sorted(m["for"] for m in got_north) == ["north", "north2"], (
        f"the queue named by the first topic received {got_north!r}")
    assert got_south == [{"for": "south"}], f"the queue named by the second topic received {got_south!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
