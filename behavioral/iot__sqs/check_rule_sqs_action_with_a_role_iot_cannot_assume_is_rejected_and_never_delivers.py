"""rule-sqs-action-with-a-role-iot-cannot-assume-is-rejected-and-never-delivers."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-sqs-action-with-a-role-iot-cannot-assume-is-rejected-and-never-delivers"
GROUP = "rule-actions"
SERVICES = ["iot", "sqs"]

_TAG_VALUE = "iot-sqs-untrusted-role"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rule_names(iot) -> set[str]:
    """Every rule name ListTopicRules returns, following nextToken."""
    names: set[str] = set()
    kwargs: dict = {"maxResults": 250}
    for _ in range(40):
        page = iot.list_topic_rules(**kwargs)
        names.update(r["ruleName"] for r in page.get("rules", []))
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError("ListTopicRules still returned a nextToken after 40 pages")


def _queue_counts(sqs, url: str) -> tuple[str, str]:
    """The queue's (visible, in-flight) approximate message counts."""
    attrs = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": _TAG_VALUE})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _role(ctx, iam, trusted_service: str, queue_arn: str) -> tuple[str, str]:
    """A role trusting only ``trusted_service``, allowed sqs:SendMessage on ``queue_arn``."""
    name = ctx.unique_name("sim2real-xsvc-iottrust-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": trusted_service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="send-one-queue",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-one-queue"),
                             "NoSuchEntity"))
    return name, arn


def _rule_payload(topic: str, queue_url: str, role_arn: str) -> dict:
    return {
        "sql": f"SELECT * FROM '{topic}'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"sqs": {"queueUrl": queue_url, "roleArn": role_arn, "useBase64": False}}],
    }


def _drain(sqs, url: str) -> list[str]:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in msgs]


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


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


@tags("axis:rejection", "cap:c7", "concern:eventing", "concern:negative-classes", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """CreateTopicRule refuses an SQS action whose role does not trust iot.amazonaws.com, so no rule
    exists and the topic's messages never reach that queue, while a role that trusts IoT delivers.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-create-role.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")

    refused_url, refused_arn = _queue(ctx, sqs, "sim2real-xsvc-iottrust-refused-")
    control_url, control_arn = _queue(ctx, sqs, "sim2real-xsvc-iottrust-control-")
    _untrusted_name, untrusted_arn = _role(ctx, iam, "lambda.amazonaws.com", refused_arn)
    _trusted_name, trusted_arn = _role(ctx, iam, "iot.amazonaws.com", control_arn)

    token = ctx.unique_name("t").replace("-", "")
    control_topic = f"sim2real/trust/{token}/control"
    refused_topic = f"sim2real/trust/{token}/refused"
    control_rule = ctx.unique_name("sim2real_xsvc_iottrust_ok_").replace("-", "_")
    refused_rule = ctx.unique_name("sim2real_xsvc_iottrust_no_").replace("-", "_")

    # The trusting twin is created after the refused role, so once it is accepted IAM has settled.
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=control_rule,
                                  topicRulePayload=_rule_payload(control_topic, control_url, trusted_arn),
                                  tags=f"sim2real={_TAG_VALUE}")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=control_rule),
                             "ResourceNotFoundException"))

    # Registered first, in case the refused create is wrongly accepted.
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=refused_rule),
                             "ResourceNotFoundException"))
    code, message = _error(lambda: iot.create_topic_rule(
        ruleName=refused_rule,
        topicRulePayload=_rule_payload(refused_topic, refused_url, untrusted_arn),
        tags=f"sim2real={_TAG_VALUE}",
    ))
    assert code == "InvalidRequestException", f"an untrusted action role was refused with {code!r}: {message!r}"
    # The role ARN sits between a fixed lead and a fixed tail; it is checked only for presence.
    assert message.startswith("AWS IoT (iot.amazonaws.com) is unable to assume role (sts:AssumeRole) on resource: "), (
        f"the refusal began unexpectedly: {message!r}"
    )
    assert message.endswith(".  If the role was just created or updated, please try again in a few seconds."), (
        f"the refusal ended unexpectedly: {message!r}"
    )
    assert untrusted_arn in message, "the refusal does not name the role IoT could not assume"

    # The listing must show the accepted twin, so the refused rule's absence is not a lagging read.
    listing_deadline = time.monotonic() + 60
    names = _rule_names(iot)
    while control_rule not in names and time.monotonic() < listing_deadline:
        time.sleep(2)
        names = _rule_names(iot)
    assert control_rule in names, "the accepted control rule never appeared in ListTopicRules"
    assert refused_rule not in names, "ListTopicRules lists the rule whose create was refused"

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))
    body = json.dumps({"probe": token})

    # The control rule may miss its first publishes; publish to both topics until it delivers.
    delivered: list[str] = []
    latency = 0.0
    for _ in range(8):
        round_start = time.monotonic()
        data.publish(topic=control_topic, qos=1, payload=body.encode())
        data.publish(topic=refused_topic, qos=1, payload=body.encode())
        deadline = round_start + 15
        while not delivered and time.monotonic() < deadline:
            delivered = _drain(sqs, control_url)
        if delivered:
            latency = time.monotonic() - round_start
            break
    assert delivered, "the IoT-trusting control rule delivered nothing after eight publishes"
    assert {json.loads(b)["probe"] for b in delivered} == {token}, f"control queue got {delivered!r}"

    # Calibrated window: no AWS signal says a refused rule will never deliver, so absence is held for
    # at least three times the control's publish-to-queue latency measured above, with a 10 s floor.
    leaked = _absent_for(lambda: _drain(sqs, refused_url), latency)
    assert leaked == [], f"{len(leaked)} message(s) reached the queue behind the refused rule: {leaked!r}"
    counts = _queue_counts(sqs, refused_url)
    assert counts == ("0", "0"), (
        f"the refused rule's queue reports visible/in-flight counts {counts!r} after the window, expected ('0', '0')"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
