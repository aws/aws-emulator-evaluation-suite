"""or-pattern-withholds-events-matching-no-branch."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "or-pattern-withholds-events-matching-no-branch"
GROUP = "event-pattern-grammar"
SERVICES = ["events", "sqs"]

SOURCE = "sim2real.orders"
KIND = "OrderPlaced"
PATTERN = {"source": [SOURCE], "detail": {"$or": [
    {"tier": ["gold"]},
    {"amount": [{"numeric": [">", 100]}]},
]}}

#: Each graded event, keyed by its probe id, and whether the pattern above selects it.
CASES = {
    "first-branch": ({"tier": "gold", "amount": 5}, True),
    "second-branch": ({"tier": "silver", "amount": 250}, True),
    "both-branches": ({"tier": "gold", "amount": 250}, True),
    "neither-at-boundary": ({"tier": "silver", "amount": 100}, False),
    "tier-case-differs": ({"tier": "Gold", "amount": 7}, False),
    "amount-as-string": ({"tier": "silver", "amount": "250"}, False),
}
WARM = {"tier": "gold", "amount": 1}
_TAG = {"Key": "sim2real", "Value": CHECK}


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


def _queue_for(ctx, sqs, rule_arn: str) -> tuple[str, str]:
    """A queue that only the given rule may send to."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _take(sqs, url: str) -> list[str]:
    """Probe ids of the events one long poll returns, each message deleted once taken."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=4).get("Messages", [])
    if msgs:
        resp = sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)])
        assert not resp.get("Failed"), f"DeleteMessageBatch failed: {resp['Failed']!r}"
    return [json.loads(m["Body"])["detail"]["probe"] for m in msgs]


def _send(ev, bus: str, details: list[dict]) -> None:
    resp = ev.put_events(Entries=[
        {"EventBusName": bus, "Source": SOURCE, "DetailType": KIND, "Detail": json.dumps(d)}
        for d in details])
    assert resp["FailedEntryCount"] == 0, f"PutEvents refused entries: {resp['Entries']!r}"


def _warm(ev, sqs, bus: str, urls: list[str]) -> None:
    """Publish an event both rules select until each queue has received one.

    A queue policy takes effect asynchronously and EventBridge reports no failure for a
    delivery it cannot make, so the graded events go out only once both paths delivered.
    """
    pending = set(urls)
    for attempt in range(6):
        _send(ev, bus, [dict(WARM, probe=f"warm-{attempt}")])
        for _ in range(5):
            pending = {u for u in pending if not _take(sqs, u)}
            if not pending:
                return
    raise AssertionError(f"{len(pending)} of 2 queues received no warm-up event in 6 rounds")


def _gather(sqs, url: str, want: set[str], budget_s: float = 120.0) -> set[str]:
    """Graded ids seen once every id in ``want`` has arrived at ``url``."""
    start = time.monotonic()
    seen: set[str] = set()
    while not want <= seen:
        seen |= {p for p in _take(sqs, url) if p in CASES}
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"after {budget_s}s {url!r} had {sorted(seen)!r}, "
                                 f"expected at least {sorted(want)!r}")
    return seen


def _drain(sqs, url: str, budget_s: float = 90.0) -> tuple[set[str], dict[str, int]]:
    """(graded ids taken, queue counters) once both message counters read zero or budget ends.

    Each round takes what the queue holds, so a late delivery joins the ids and, until taken,
    keeps a counter above zero.
    """
    start = time.monotonic()
    seen: set[str] = set()
    while True:
        seen |= {p for p in _take(sqs, url) if p in CASES}
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
            "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
        counts = {k: int(v) for k, v in attrs.items()}
        if not any(counts.values()) or time.monotonic() - start > budget_s:
            return seen, counts


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A rule whose $or pattern joins an equality branch and a numeric > 100 branch withholds events
    matching neither, at the boundary, in other case or as a numeric string, and delivers the rest.
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")
    nf = "ResourceNotFoundException"

    bus = ctx.unique_name("sim2real-xsvc-bus-")
    ev.create_event_bus(Name=bus, Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), nf))

    rules = {}
    for role, pattern in (("probe", PATTERN), ("control", {"source": [SOURCE]})):
        name = f"{bus}-{role}"
        arn = ev.put_rule(Name=name, EventBusName=bus, EventPattern=json.dumps(pattern),
                          State="ENABLED", Tags=[_TAG])["RuleArn"]
        ctx.on_cleanup(_teardown(lambda n=name: ev.delete_rule(Name=n, EventBusName=bus), nf))
        url, qarn = _queue_for(ctx, sqs, arn)
        resp = ev.put_targets(Rule=name, EventBusName=bus, Targets=[{"Id": "queue", "Arn": qarn}])
        ctx.on_cleanup(_teardown(
            lambda n=name: ev.remove_targets(Rule=n, EventBusName=bus, Ids=["queue"]), nf))
        assert resp["FailedEntryCount"] == 0, f"PutTargets failed: {resp['FailedEntries']!r}"
        rules[role] = url

    _warm(ev, sqs, bus, list(rules.values()))
    selected = {pid for pid, (_, hit) in CASES.items() if hit}
    sent = time.monotonic()
    _send(ev, bus, [dict(detail, probe=pid) for pid, (detail, _) in CASES.items()])

    control_seen = _gather(sqs, rules["control"], set(CASES))
    assert control_seen == set(CASES), (
        f"the catch-all rule delivered {sorted(control_seen)!r}, expected {sorted(CASES)!r}")
    probe_seen = _gather(sqs, rules["probe"], selected)
    latency = time.monotonic() - sent

    # Both rules took the same PutEvents call, so the slower of their deliveries bounds how late a
    # withheld event could still arrive; absence is held for three times that.
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        probe_seen |= {p for p in _take(sqs, rules["probe"]) if p in CASES}
    late, counts = _drain(sqs, rules["probe"])
    probe_seen |= late
    assert not any(counts.values()), (
        f"the rule's queue still reports {counts!r} after every message was taken")
    assert probe_seen == selected, (
        f"the $or rule delivered {sorted(probe_seen)!r} over {window:.0f}s, "
        f"expected exactly {sorted(selected)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
