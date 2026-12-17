"""events-cidr-on-a-key-inside-an-array-of-objects-delivers-when-any-element-is-inside."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-cidr-on-a-key-inside-an-array-of-objects-delivers-when-any-element-is-inside"
GROUP = "event-pattern-delivery"
SERVICES = ["events", "sqs"]

KIND = "route trace"
FIELD = "hops"
MATCHER = {"detail": {FIELD: {"addr": [{"cidr": "10.20.0.0/16"}]}}}
PRIMER = [{"addr": "10.20.0.1"}]

# case -> (value of detail.hops, whether the rule delivers it)
CASES = {
    "second-element-inside": ([{"addr": "203.0.113.5"}, {"addr": "10.20.140.7"}], True),
    "block-last-address": ([{"addr": "10.20.255.255"}], True),
    "nested-address-list": ([{"addr": ["192.0.2.1", "10.20.9.9"]}], True),
    "just-past-block": ([{"addr": "10.21.0.0"}], False),
    "just-before-block": ([{"addr": "10.19.255.255"}], False),
    "no-element-inside": ([{"addr": "198.51.100.1"}, {"addr": "192.0.2.1"}], False),
    "inside-under-another-key": ([{"via": "10.20.0.1", "addr": "192.0.2.1"}], False),
    "empty-array": ([], False),
}


def _quietly_gone(undo, *gone_codes: str):
    """A teardown that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def teardown() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return teardown


def _wait_s(ctx, cap: float) -> float:
    """``cap`` seconds, shortened to leave headroom before the runner's own budget ends."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 45.0))


def _own_queue(ctx, sqs, role: str) -> tuple[str, str]:
    """A tagged queue of this check, with its delete registered; returns (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-{role}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_quietly_gone(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _route(ctx, events, sqs, bus: str, name: str, pattern: dict, url: str, queue_arn: str) -> None:
    """A rule on ``bus`` whose only target is the queue; the queue admits that rule alone."""
    rule_arn = events.put_rule(Name=name, EventBusName=bus, EventPattern=json.dumps(pattern),
                               State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_quietly_gone(lambda: events.delete_rule(Name=name, EventBusName=bus),
                                 "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnRuleOnly",
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    out = events.put_targets(Rule=name, EventBusName=bus, Targets=[{"Id": "own-queue", "Arn": queue_arn}])
    assert out["FailedEntryCount"] == 0, f"PutTargets refused the queue target: {out['FailedEntries']!r}"
    ctx.on_cleanup(_quietly_gone(
        lambda: events.remove_targets(Rule=name, EventBusName=bus, Ids=["own-queue"]),
        "ResourceNotFoundException"))


def _collect(sqs, url: str, into: dict) -> None:
    """One receive: each event is kept by its detail case (duplicates collapse) and deleted."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in got.get("Messages", []):
        event = json.loads(msg["Body"])
        into.setdefault(event.get("detail", {}).get("case"), event)
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _entry(bus: str, source: str, case: str, value) -> dict:
    return {"EventBusName": bus, "Source": source, "DetailType": KIND,
            "Detail": json.dumps({"case": case, FIELD: value}, ensure_ascii=False)}


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A cidr matcher on a key of the objects in an array delivers the event when any element holds an
    address inside the block, its last address and a nested list included, and withholds one whose
    only inside address sits under another key; TestEventPattern gives each event the same verdict.
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-cidra-")
    source = ctx.unique_name("sim2real.trace-")

    tally_url, tally_arn = _own_queue(ctx, sqs, "cidra-all")
    probe_url, probe_arn = _own_queue(ctx, sqs, "cidra-hit")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_quietly_gone(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    probe_pattern = {"source": [source], "detail-type": [KIND], **MATCHER}
    _route(ctx, events, sqs, bus, f"{bus}-all", {"source": [source]}, tally_url, tally_arn)
    _route(ctx, events, sqs, bus, f"{bus}-hit", probe_pattern, probe_url, probe_arn)

    verdicts = {}
    for case, (value, _want) in CASES.items():
        envelope = {"version": "0", "id": "0d9c2a7e-4b1f-4e55-9a31-5c8e2f7a1b20", "detail-type": KIND,
                    "source": source, "account": ctx.account, "time": "2026-03-01T12:00:00Z",
                    "region": ctx.region, "resources": [], "detail": {"case": case, FIELD: value}}
        verdicts[case] = events.test_event_pattern(EventPattern=json.dumps(probe_pattern),
                                                   Event=json.dumps(envelope))["Result"]
    wanted = {case for case, (_v, want) in CASES.items() if want}
    assert verdicts == {c: c in wanted for c in CASES}, f"TestEventPattern verdicts were {verdicts!r}"

    # A primer both rules match proves the operator rule's own wiring and measures its latency.
    probe: dict = {}
    tally: dict = {}
    started = time.monotonic()
    sent = events.put_events(Entries=[_entry(bus, source, "primer", PRIMER)])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused the primer: {sent['Entries']!r}"
    limit = started + _wait_s(ctx, 150)
    while "primer" not in probe:
        assert time.monotonic() < limit, f"the primer never reached the operator rule's queue: {probe!r}"
        _collect(sqs, probe_url, probe)
    latency = time.monotonic() - started

    sent = events.put_events(Entries=[_entry(bus, source, c, v) for c, (v, _w) in CASES.items()])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"
    limit = time.monotonic() + _wait_s(ctx, 150)
    while not set(CASES) <= set(tally):
        assert time.monotonic() < limit, f"the match-all rule delivered only {sorted(tally)!r}"
        _collect(sqs, tally_url, tally)
        _collect(sqs, probe_url, probe)
    # Every case has crossed the bus; hold the operator queue open for three times the primer's trip.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        _collect(sqs, probe_url, probe)

    delivered = set(probe) - {"primer"}
    assert delivered == wanted, f"the operator rule delivered {sorted(delivered)!r}, expected {sorted(wanted)!r}"
    for case in wanted:
        got = probe[case]
        assert (got["source"], got["detail-type"], got["detail"]) == (
            source, KIND, {"case": case, FIELD: CASES[case][0]}), f"{case!r} arrived altered: {got!r}"
    assert set(tally) == set(CASES) | {"primer"}, f"the match-all queue held {sorted(tally)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
