"""events-pattern-cidr-withholds-an-address-list-with-no-member-inside-the-block."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-pattern-cidr-withholds-an-address-list-with-no-member-inside-the-block"
GROUP = "event-propagation"
SERVICES = ["events", "sqs"]

_KIND = "sim2real.cidr-list"
# detail.peers per case; the rule asks for a peer inside 198.51.100.0/24.
_CASES = {
    "one-member-inside": ["203.0.113.9", "198.51.100.20"],
    "lone-address-inside": "198.51.100.255",
    "all-outside": ["203.0.113.9", "192.0.2.100", "10.51.100.20"],
    "address-with-port": "198.51.100.20:443",
    "block-notation": "198.51.100.0/24",
    "ipv6-address": "2001:db8::14",
    "empty-list": [],
}
_DELIVERED = {"one-member-inside", "lone-address-inside"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _take(sqs, url: str) -> list[dict]:
    """Every envelope one long poll returns, deleted once read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", []
    )
    if msgs:
        sqs.delete_message_batch(
            QueueUrl=url,
            Entries=[{"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)],
        )
    return [json.loads(m["Body"]) for m in msgs]


_DEPTH = (
    "ApproximateNumberOfMessages",
    "ApproximateNumberOfMessagesNotVisible",
    "ApproximateNumberOfMessagesDelayed",
)


def _depth(sqs, url: str) -> dict[str, int]:
    """The queue's own count of messages still waiting, in flight or delayed."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=list(_DEPTH))["Attributes"]
    return {name: int(attrs[name]) for name in _DEPTH}


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A cidr matcher withholds an address list none of whose members lies inside the block, and an
    address with a port, the block's own notation or an IPv6 address, while a list with one member
    inside is delivered intact; TestEventPattern gives the same verdicts."""
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-xsvc-cidr-")
    events.create_event_bus(Name=bus, Tags=labels)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    queue = ctx.unique_name("sim2real-xsvc-cidr-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=url),
            "AWS.SimpleQueueService.NonExistentQueue",
            "QueueDoesNotExist",
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    source = f"sim2real.{ctx.unique_name('emit-')}"
    pattern = {"source": [source], "detail-type": [_KIND],
               "detail": {"peers": [{"cidr": "198.51.100.0/24"}]}}
    rule = ctx.unique_name("sim2real-xsvc-cidr-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern), Tags=labels
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"]),
            "ResourceNotFoundException",
        )
    )
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the queue: {added['FailedEntries']!r}"

    for case, peers in _CASES.items():
        probe = {
            "version": "0", "id": "7e2a4c6d-5555-4666-8777-88889999aaaa", "detail-type": _KIND,
            "source": source, "account": ctx.account, "time": "2026-01-01T00:00:00Z",
            "region": ctx.region, "resources": [], "detail": {"case": case, "peers": peers},
        }
        verdict = events.test_event_pattern(EventPattern=json.dumps(pattern), Event=json.dumps(probe))
        assert verdict["Result"] is (case in _DELIVERED), (
            f"TestEventPattern said {verdict['Result']!r} for peers {peers!r}; "
            f"expected {case in _DELIVERED!r}"
        )

    sent = events.put_events(Entries=[
        {"Source": source, "DetailType": _KIND, "EventBusName": bus,
         "Detail": json.dumps({"case": case, "peers": peers})}
        for case, peers in _CASES.items()
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    arrived: dict[str, dict] = {}
    started = time.monotonic()
    budget = min(180.0, max(30.0, (ctx.time_left() or 240.0) - 60.0))
    while not _DELIVERED <= set(arrived):
        for env in _take(sqs, url):
            arrived.setdefault(env["detail"]["case"], env)
        if time.monotonic() - started > budget:
            raise AssertionError(
                f"after {budget:.0f}s only {sorted(arrived)!r} of the inside cases "
                f"{sorted(_DELIVERED)!r} reached the queue"
            )
    latency = time.monotonic() - started

    # The inside cases rode the same PutEvents call, so their arrival bounds the others' trip.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        for env in _take(sqs, url):
            arrived.setdefault(env["detail"]["case"], env)
    # The queue itself must hold nothing either: every delivery was received and deleted above.
    depth = _depth(sqs, url)
    assert depth == dict.fromkeys(_DEPTH, 0), (
        f"after the hold the queue still counts {depth!r}; every delivered event was already "
        f"received and deleted"
    )
    leaked = sorted(set(arrived) - _DELIVERED)
    assert leaked == [], (
        f"cidr 198.51.100.0/24 delivered {[(c, _CASES[c]) for c in leaked]!r}, none inside the block"
    )

    for case in sorted(_DELIVERED):
        got = arrived[case]["detail"]["peers"]
        assert got == _CASES[case], f"case {case!r} arrived with peers {got!r}, sent {_CASES[case]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
