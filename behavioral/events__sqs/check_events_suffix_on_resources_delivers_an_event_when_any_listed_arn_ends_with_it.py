"""events-suffix-on-resources-delivers-an-event-when-any-listed-arn-ends-with-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-suffix-on-resources-delivers-an-event-when-any-listed-arn-ends-with-it"
GROUP = "event-pattern-delivery"
SERVICES = ["events", "sqs"]

KIND = "ledger change"
SUFFIX = "/ledger"
MATCHER = {"resources": [{"suffix": SUFFIX}]}
PRIMER = ["sub/ledger"]

# case -> (resource paths that become table ARNs in the event's resources, whether the rule delivers it)
CASES = {
    "second-arn-ends-with-it": (["audit-log", "ledger"], True),
    "only-arn-ends-with-it": (["ledger"], True),
    "suffix-mid-arn": (["ledger-archive"], False),
    "other-case": (["LEDGER"], False),
    "name-ends-without-separator": (["subledger"], False),
    "no-resources": ([], False),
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


def _arns(table_prefix: str, paths: list[str]) -> list[str]:
    """Table ARNs in the check's own partition, Region and account for each path."""
    return [f"{table_prefix}{p}" for p in paths]


def _entry(bus: str, source: str, case: str, resources: list[str]) -> dict:
    return {"EventBusName": bus, "Source": source, "DetailType": KIND, "Resources": resources,
            "Detail": json.dumps({"case": case})}


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A suffix matcher on the top-level resources array delivers an event when any listed ARN ends
    with the operand and withholds one whose ARNs only hold it mid-string, in another case, without
    its separator, or that lists none; TestEventPattern gives each event the same verdict.
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-sfxr-")
    source = ctx.unique_name("sim2real.ledger-")

    tally_url, tally_arn = _own_queue(ctx, sqs, "sfxr-all")
    probe_url, probe_arn = _own_queue(ctx, sqs, "sfxr-hit")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_quietly_gone(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    partition = bus_arn.split(":")[1]
    table_prefix = f"arn:{partition}:dynamodb:{ctx.region}:{ctx.account}:table/"
    sent_resources = {case: _arns(table_prefix, paths) for case, (paths, _w) in CASES.items()}

    probe_pattern = {"source": [source], "detail-type": [KIND], **MATCHER}
    _route(ctx, events, sqs, bus, f"{bus}-all", {"source": [source]}, tally_url, tally_arn)
    _route(ctx, events, sqs, bus, f"{bus}-hit", probe_pattern, probe_url, probe_arn)

    verdicts = {}
    for case in CASES:
        envelope = {"version": "0", "id": "0d9c2a7e-4b1f-4e55-9a31-5c8e2f7a1b20", "detail-type": KIND,
                    "source": source, "account": ctx.account, "time": "2026-03-01T12:00:00Z",
                    "region": ctx.region, "resources": sent_resources[case], "detail": {"case": case}}
        verdicts[case] = events.test_event_pattern(EventPattern=json.dumps(probe_pattern),
                                                   Event=json.dumps(envelope))["Result"]
    wanted = {case for case, (_v, want) in CASES.items() if want}
    assert verdicts == {c: c in wanted for c in CASES}, f"TestEventPattern verdicts were {verdicts!r}"

    # A primer both rules match proves the operator rule's own wiring and measures its latency.
    probe: dict = {}
    tally: dict = {}
    started = time.monotonic()
    sent = events.put_events(Entries=[_entry(bus, source, "primer", _arns(table_prefix, PRIMER))])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused the primer: {sent['Entries']!r}"
    limit = started + _wait_s(ctx, 150)
    while "primer" not in probe:
        assert time.monotonic() < limit, f"the primer never reached the operator rule's queue: {probe!r}"
        _collect(sqs, probe_url, probe)
    latency = time.monotonic() - started

    sent = events.put_events(Entries=[_entry(bus, source, c, sent_resources[c]) for c in CASES])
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
    assert delivered == wanted, f"the suffix rule delivered {sorted(delivered)!r}, expected {sorted(wanted)!r}"
    for case in wanted:
        got = probe[case]
        assert (got["source"], got["detail-type"], got["resources"], got["detail"]) == (
            source, KIND, sent_resources[case], {"case": case}), f"{case!r} arrived altered: {got!r}"
    assert set(tally) == set(CASES) | {"primer"}, f"the match-all queue held {sorted(tally)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
