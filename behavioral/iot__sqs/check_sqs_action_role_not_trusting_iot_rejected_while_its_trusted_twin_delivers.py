"""sqs-action-role-not-trusting-iot-rejected-while-its-trusted-twin-delivers."""
from __future__ import annotations

import json
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-action-role-not-trusting-iot-rejected-while-its-trusted-twin-delivers"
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


def _refused(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; raises when it succeeds instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected CreateTopicRule to be refused, it returned {out!r}")


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _sending_role(ctx, iam, service: str, queue_arn: str) -> str:
    """A role trusting ``service`` whose inline policy allows sqs:SendMessage on ``queue_arn``."""
    name = ctx.unique_name("sim2real-xsvc-trust-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                             "NoSuchEntity"))
    return arn


def _rule_names(iot, topic: str) -> list[str]:
    return [r["ruleName"] for page in iot.get_paginator("list_topic_rules").paginate(topic=topic)
            for r in page["rules"]]


def _data_plane(ctx, iot):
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


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateTopicRule refuses an SQS action whose role IoT cannot assume and creates no rule; the
    twin rule whose role trusts iot.amazonaws.com is created and alone delivers the message.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-create-role.html
    """
    iot, sqs, iam = ctx.client("iot"), ctx.client("sqs"), ctx.client("iam")

    qname = ctx.unique_name("sim2real-xsvc-trust-q-")
    qurl = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=qurl), _GONE_QUEUE))
    qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    trusted_arn = _sending_role(ctx, iam, "iot.amazonaws.com", qarn)
    # A valid role that grants the same send but trusts another service, so IoT cannot assume it.
    role_arn = _sending_role(ctx, iam, "lambda.amazonaws.com", qarn)

    base = ctx.unique_name("sim2real-xsvc-trust-")
    topic = f"sim2real/{base}/t"
    trusted_rule = base.replace("-", "_") + "_ok"
    refused_rule = base.replace("-", "_") + "_no"

    def payload(role: str) -> dict:
        return {"sql": f"SELECT * FROM '{topic}'", "awsIotSqlVersion": "2016-03-23",
                "ruleDisabled": False,
                "actions": [{"sqs": {"queueUrl": qurl, "roleArn": role, "useBase64": False}}]}

    # The create is the trusted role's first use, retried with a bound while it propagates.
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=trusted_rule, topicRulePayload=payload(trusted_arn),
                                  tags=f"sim2real={CHECK}")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=trusted_rule), *_GONE_RULE))

    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=refused_rule), *_GONE_RULE))
    got = _refused(lambda: iot.create_topic_rule(ruleName=refused_rule,
                                                 topicRulePayload=payload(role_arn),
                                                 tags=f"sim2real={CHECK}"))
    expected = (f"AWS IoT (iot.amazonaws.com) is unable to assume role (sts:AssumeRole) on resource: "
                f"{role_arn}.  If the role was just created or updated, please try again in a few "
                f"seconds.")
    assert got == ("InvalidRequestException", expected), (
        f"CreateTopicRule with a role trusting only another service answered {got!r}")
    listed = _rule_names(iot, topic)
    assert listed == [trusted_rule], f"after the refusal the topic lists rules {listed!r}"

    _data_plane(ctx, iot).publish(topic=topic, qos=1, payload=json.dumps({"seq": base}).encode())
    bodies: list[dict] = []
    deadline = time.monotonic() + 180
    while True:
        msgs = sqs.receive_message(QueueUrl=qurl, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", [])
        for m in msgs:
            bodies.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=qurl, ReceiptHandle=m["ReceiptHandle"])
        if bodies and not msgs:
            break
        assert time.monotonic() < deadline, "the rule naming the trusted role delivered nothing"
    # Only the trusted rule exists, so one publish yields exactly one message.
    assert bodies == [{"seq": base}], f"one publish put {bodies!r} on the queue"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
