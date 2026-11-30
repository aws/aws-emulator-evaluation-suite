"""cidr-ipv6-block-delivers-every-textual-form-of-an-address-inside-it."""

from __future__ import annotations

import ipaddress
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cidr-ipv6-block-delivers-every-textual-form-of-an-address-inside-it"
GROUP = "event-pattern"
SERVICES = ["events"]

_BLOCK = "2001:db8:abcd::/48"

# case -> the address text the event carries. Expected verdicts come from ipaddress: the same
# address in compressed, expanded or upper-case form is inside the block, and the addresses one
# below and one above its ends are not.
_CASES = {
    "compressed": "2001:db8:abcd::5",
    "expanded": "2001:0db8:abcd:0000:0000:0000:0000:0005",
    "upper-case": "2001:DB8:ABCD::5",
    "block-start": "2001:db8:abcd::",
    "block-end": "2001:db8:abcd:ffff:ffff:ffff:ffff:ffff",
    "below-block": "2001:db8:abcc:ffff:ffff:ffff:ffff:ffff",
    "above-block": "2001:db8:abce::",
    "ipv4": "10.0.0.5",
}


def _inside(text: str) -> bool:
    addr = ipaddress.ip_address(text)
    return addr.version == 6 and addr in ipaddress.ip_network(_BLOCK)


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_rule(events, rule: str, bus: str) -> None:
    events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"])
    events.delete_rule(Name=rule, EventBusName=bus)


def _received(sqs, url: str, source: str) -> list[str]:
    """Cases carried by one receive's messages from ``source``; every message read is deleted."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    cases = []
    for msg in got.get("Messages", []):
        body = json.loads(msg["Body"])
        if body.get("source") == source:
            cases.append(body["detail"]["case"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return cases


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An IPv6 cidr rule delivers an address inside the block whatever its textual form
    (compressed, zero-padded, upper-case) and nothing one address outside either end.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    bus = ctx.unique_name("sim2real-cidr6-")
    source = f"sim2real.{bus}"

    want = {case for case, text in _CASES.items() if _inside(text)}
    assert want == {"compressed", "expanded", "upper-case", "block-start", "block-end"}, (
        f"derivation error: ipaddress places {sorted(want)!r} inside {_BLOCK}"
    )

    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=bus, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    pattern = json.dumps({"source": [source], "detail": {"ip": [{"cidr": _BLOCK}]}})
    rule_arn = events.put_rule(Name=bus, EventBusName=bus, EventPattern=pattern,
                               Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_rule(events, bus, bus), "ResourceNotFoundException"))

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    put = events.put_targets(Rule=bus, EventBusName=bus, Targets=[{"Id": "sink", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"

    tep_hits = set()
    for case, text in _CASES.items():
        event = {
            "id": "c4d2e6f8-1a3b-4c5d-8e7f-9a0b1c2d3e4f", "detail-type": "CidrProbe",
            "source": source, "account": ctx.account, "time": "2024-03-01T12:00:00Z",
            "region": ctx.region, "resources": [], "detail": {"case": case, "ip": text},
        }
        if events.test_event_pattern(EventPattern=pattern, Event=json.dumps(event))["Result"]:
            tep_hits.add(case)
    assert tep_hits == want, (
        f"TestEventPattern matched {sorted(tep_hits)!r}, expected {sorted(want)!r}"
    )

    sent = events.put_events(Entries=[
        {"Source": source, "DetailType": "CidrProbe", "EventBusName": bus,
         "Detail": json.dumps({"case": case, "ip": text})}
        for case, text in _CASES.items()
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    # The addresses inside the block are the positive control; after they arrive the queue is
    # read for three times their latency so a late delivery of an outside address is caught.
    seen: list[str] = []
    start = time.monotonic()
    deadline = start + max(30.0, min(180.0, ctx.time_left() - 60))
    while not want <= set(seen):
        seen.extend(_received(sqs, url, source))
        if time.monotonic() > deadline:
            raise AssertionError(
                f"only {sorted(set(seen))!r} of the inside cases {sorted(want)!r} arrived"
            )
    hold_until = time.monotonic() + max(10.0, 3 * (time.monotonic() - start))
    while time.monotonic() < hold_until:
        seen.extend(_received(sqs, url, source))

    stray = sorted(set(seen) - want)
    assert stray == [], f"addresses outside {_BLOCK} were delivered: {stray!r}"
    assert set(seen) == want, f"the queue received {sorted(set(seen))!r}, expected {sorted(want)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
