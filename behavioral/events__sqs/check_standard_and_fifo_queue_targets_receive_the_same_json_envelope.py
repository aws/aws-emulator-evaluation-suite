"""standard-and-fifo-queue-targets-receive-the-same-json-envelope."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-and-fifo-queue-targets-receive-the-same-json-envelope"
GROUP = "eventing"
SERVICES = ["events", "sqs"]

_DELIVERY_WAIT_S = 120.0
_ENVELOPE_KEYS = {"version", "id", "detail-type", "source", "account", "time", "region",
                  "resources", "detail"}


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


def _allow_rule(sqs, url: str, queue_arn: str, rule_arn: str) -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


def _first_message(sqs, url: str, label: str) -> dict:
    """The first message on ``url``, long-polled within the delivery wait."""
    deadline = time.monotonic() + _DELIVERY_WAIT_S
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10,
            MessageSystemAttributeNames=["All"],
        ).get("Messages", [])
        if msgs:
            return msgs[0]
    raise AssertionError(f"no event reached the {label} queue within {_DELIVERY_WAIT_S}s")


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """One event routed to a standard and a FIFO queue arrives in both as the identical raw JSON
    envelope; the FIFO copy carries the target's group id and a content-based deduplication id.
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")
    sim_tag = {"sim2real": CHECK}

    bus = ctx.unique_name("sim2real-xsvc-envbus-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-xsvc-envrule-")
    rule_arn = ev.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"source": ["sim2real.envelope"]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    std_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-envstd-"), tags=sim_tag)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=std_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    fifo_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-envfifo-") + ".fifo", tags=sim_tag,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=fifo_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arns = {}
    for url in (std_url, fifo_url):
        arns[url] = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        _allow_rule(sqs, url, arns[url], rule_arn)

    group = "orders-west"
    put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[
        {"Id": "standard", "Arn": arns[std_url]},
        {"Id": "fifo", "Arn": arns[fifo_url], "SqsParameters": {"MessageGroupId": group}},
    ])
    ctx.on_cleanup(_teardown(lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["standard", "fifo"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused a queue target: {put['FailedEntries']!r}"

    detail = {"order": ctx.unique_name("o-"), "qty": 3, "price": 12.5, "gift": False, "note": None,
              "lines": [{"sku": "A-1"}, {"sku": "B-2"}], "text": "café \"quoted\""}
    sent = ev.put_events(Entries=[{
        "EventBusName": bus, "Source": "sim2real.envelope", "DetailType": "Order Placed",
        "Detail": json.dumps(detail),
    }])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused the event: {sent['Entries']!r}"
    event_id = sent["Entries"][0]["EventId"]

    std_msg = _first_message(sqs, std_url, "standard")
    fifo_msg = _first_message(sqs, fifo_url, "FIFO")
    std_body = json.loads(std_msg["Body"])
    fifo_body = json.loads(fifo_msg["Body"])

    assert set(std_body) == _ENVELOPE_KEYS, f"standard body keys were {sorted(std_body)!r}"
    assert std_body["id"] == event_id, f"delivered id {std_body['id']!r} is not the PutEvents id {event_id!r}"
    assert std_body["detail"] == detail, f"delivered detail {std_body['detail']!r} differs from {detail!r}"
    fixed = {k: std_body[k] for k in ("version", "detail-type", "source", "account", "region", "resources")}
    want = {"version": "0", "detail-type": "Order Placed", "source": "sim2real.envelope",
            "account": ctx.account, "region": ctx.region, "resources": []}
    assert fixed == want, f"envelope fields were {fixed!r}, expected {want!r}"
    assert fifo_body == std_body, (
        f"the FIFO queue received a different envelope: {fifo_body!r} vs standard {std_body!r}"
    )

    attrs = fifo_msg["Attributes"]
    assert attrs.get("MessageGroupId") == group, (
        f"FIFO copy's MessageGroupId was {attrs.get('MessageGroupId')!r}, expected {group!r}"
    )
    dedup = hashlib.sha256(fifo_msg["Body"].encode("utf-8")).hexdigest()
    assert attrs.get("MessageDeduplicationId") == dedup, (
        f"FIFO copy's MessageDeduplicationId was {attrs.get('MessageDeduplicationId')!r}, "
        f"expected the SHA-256 of its body {dedup!r}"
    )
    assert "MessageGroupId" not in std_msg["Attributes"], (
        f"the standard copy carries a MessageGroupId: {std_msg['Attributes'].get('MessageGroupId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
