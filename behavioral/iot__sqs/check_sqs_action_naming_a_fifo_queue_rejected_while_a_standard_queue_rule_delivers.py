"""sqs-action-naming-a-fifo-queue-rejected-while-a-standard-queue-rule-delivers."""
from __future__ import annotations

import json
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-action-naming-a-fifo-queue-rejected-while-a-standard-queue-rule-delivers"
GROUP = "rule-actions"
SERVICES = ["iot", "sqs"]

_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_GONE_RULE = ("ResourceNotFoundException",)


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
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _make_queue(ctx, sqs, label: str, fifo: bool) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-fq-{label}-") + (".fifo" if fifo else "")
    attrs = {"FifoQueue": "true", "ContentBasedDeduplication": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _iot_role(ctx, iam, arns: list[str]) -> str:
    """A role the rules engine may assume, allowed to send to both queues."""
    name = ctx.unique_name("sim2real-xsvc-fq-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": arns}]}
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                             "NoSuchEntity"))
    return arn


def _payload(topic: str, queue_url: str, role_arn: str) -> dict:
    return {"sql": f"SELECT * FROM '{topic}'", "awsIotSqlVersion": "2016-03-23",
            "ruleDisabled": False,
            "actions": [{"sqs": {"queueUrl": queue_url, "roleArn": role_arn, "useBase64": False}}]}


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


def _create_control_rule(ctx, iot, rule: str, payload: dict) -> None:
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
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule), *_GONE_RULE))


def _publisher(ctx, iot):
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


def _first_body(sqs, url: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                   WaitTimeSeconds=2).get("Messages", [])
        if msgs:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msgs[0]["ReceiptHandle"])
            return json.loads(msgs[0]["Body"])
        if time.monotonic() > deadline:
            raise AssertionError(f"the standard queue received nothing in {budget_s}s")


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateTopicRule refuses an SQS action whose queue is FIFO, which the action does not
    support, and creates no rule; the same action on a standard queue is created and delivers.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/sqs-rule-action.html
    """
    iot, sqs, iam = ctx.client("iot"), ctx.client("sqs"), ctx.client("iam")

    std_url, std_arn = _make_queue(ctx, sqs, "std", fifo=False)
    fifo_url, fifo_arn = _make_queue(ctx, sqs, "fifo", fifo=True)
    role_arn = _iot_role(ctx, iam, [std_arn, fifo_arn])

    base = ctx.unique_name("sim2real-xsvc-fq-")
    topic = f"sim2real/{base}/in"
    control = base.replace("-", "_") + "_std"
    _create_control_rule(ctx, iot, control, _payload(topic, std_url, role_arn))

    refused = base.replace("-", "_") + "_fifo"
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=refused), *_GONE_RULE))
    got = _refusal(lambda: iot.create_topic_rule(
        ruleName=refused, topicRulePayload=_payload(topic, fifo_url, role_arn),
        tags=f"sim2real={CHECK}"))
    assert got == ("InvalidRequestException", "Sqs action does not support Sqs FIFO Queues."), (
        f"CreateTopicRule naming a FIFO queue answered {got!r}")

    names = [r["ruleName"] for page in iot.get_paginator("list_topic_rules").paginate(topic=topic)
             for r in page["rules"]]
    assert names == [control], f"rules listed on the topic after the refusal: {names!r}"

    _publisher(ctx, iot).publish(topic=topic, qos=1, payload=json.dumps({"probe": base}).encode())
    body = _first_body(sqs, std_url, 180)
    assert body == {"probe": base}, f"the standard queue's rule delivered {body!r}"
    depth = sqs.get_queue_attributes(QueueUrl=fifo_url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    assert depth == {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the FIFO queue holds messages though no rule names it: {depth!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
