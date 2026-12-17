"""rule-sqs-action-queue-url-template-routes-each-message-by-its-topic-segment."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit, urlunsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-sqs-action-queue-url-template-routes-each-message-by-its-topic-segment"
GROUP = "rule-actions"
SERVICES = ["iot", "sqs"]

_TAG_VALUE = "iot-sqs-url-template"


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


def _queue(ctx, sqs, name: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=name, tags={"sim2real": _TAG_VALUE})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _rule_role(ctx, iam, queue_arns: list[str]) -> str:
    """The role the rule's action assumes: sqs:SendMessage on exactly the routed queues."""
    name = ctx.unique_name("sim2real-xsvc-iotroute-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="routed-send",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="routed-send"),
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
    """Create the rule, waiting out the new role's propagation with a bounded backoff."""
    for attempt in range(10):
        try:
            iot.create_topic_rule(ruleName=rule, topicRulePayload=payload,
                                  tags=f"sim2real={_TAG_VALUE}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
            continue
        ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule),
                                 "ResourceNotFoundException"))
        return


def _bodies(sqs, url: str) -> list[dict]:
    """One short receive, parsed; what was read is deleted."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


def _queue_counts(sqs, url: str) -> tuple[str, str]:
    """The queue's (visible, in-flight) approximate message counts."""
    attrs = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """An SQS action whose queueUrl ends in ${topic(3)} sends each message to the queue its topic
    names, so one rule fans two topics out to two queues and neither queue sees the other's message.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/sqs-rule-action.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")

    first_name = ctx.unique_name("sim2real-xsvc-iotroute-a-")
    second_name = ctx.unique_name("sim2real-xsvc-iotroute-b-")
    first_url, first_arn = _queue(ctx, sqs, first_name)
    second_url, second_arn = _queue(ctx, sqs, second_name)
    role_arn = _rule_role(ctx, iam, [first_arn, second_arn])

    # The template keeps the published queue URL and swaps its queue-name segment.
    parts = urlsplit(first_url)
    prefix_path = parts.path.rsplit("/", 1)[0]
    assert parts.path == f"{prefix_path}/{first_name}", f"queue URL path was {parts.path!r}"
    template = urlunsplit((parts.scheme, parts.netloc, prefix_path + "/${topic(3)}", "", ""))

    root = ctx.unique_name("route").replace("-", "")
    rule = ctx.unique_name("sim2real_xsvc_iotroute_").replace("-", "_")
    _put_rule(ctx, iot, rule, {
        "sql": f"SELECT seq, topic(3) AS routed FROM 'sim2real/{root}/+'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [{"sqs": {"queueUrl": template, "roleArn": role_arn, "useBase64": False}}],
    })
    stored = iot.get_topic_rule(ruleName=rule)["rule"]["actions"][0]["sqs"]["queueUrl"]
    assert stored == template, f"the rule stored queueUrl {stored!r}, expected the template {template!r}"

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))

    routes = {first_name: (first_url, 1), second_name: (second_url, 2)}
    seen: dict[str, list[dict]] = {first_name: [], second_name: []}
    # A rule created moments ago may miss the first publishes; publish again until each arrives.
    latency = 0.0
    for _ in range(8):
        round_start = time.monotonic()
        for name, (_url, seq) in routes.items():
            if not seen[name]:
                data.publish(topic=f"sim2real/{root}/{name}", qos=1, payload=json.dumps({"seq": seq}).encode())
        deadline = round_start + 15
        while not all(seen.values()) and time.monotonic() < deadline:
            for name, (url, _seq) in routes.items():
                seen[name] += _bodies(sqs, url)
        if all(seen.values()):
            latency = time.monotonic() - round_start
            break
    assert all(seen.values()), f"bodies per queue after eight rounds: { {k: len(v) for k, v in seen.items()} }"

    # Calibrated window: no AWS signal says a misrouted copy will never come, so both queues are held
    # for at least three times the publish-to-queue latency measured above, with a 10 s floor.
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        for name, (url, _seq) in routes.items():
            seen[name] += _bodies(sqs, url)

    for name, (_url, seq) in routes.items():
        got = {json.dumps(b, sort_keys=True) for b in seen[name]}
        want = json.dumps({"routed": name, "seq": seq}, sort_keys=True)
        assert got == {want}, f"the queue routed by topic segment {seq} received {sorted(got)!r}, expected {want!r}"

    # Every delivered message was received and deleted, so a queue still counting one holds a stray copy.
    # The counts are approximate and may trail the deletes, hence the bounded poll.
    counts_deadline = time.monotonic() + 60
    counts = {name: _queue_counts(sqs, url) for name, (url, _seq) in routes.items()}
    while any(c != ("0", "0") for c in counts.values()) and time.monotonic() < counts_deadline:
        time.sleep(2)
        counts = {name: _queue_counts(sqs, url) for name, (url, _seq) in routes.items()}
    assert all(c == ("0", "0") for c in counts.values()), (
        f"visible/in-flight counts per routed queue stayed {sorted(counts.values())!r}, expected ('0', '0') on each"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
