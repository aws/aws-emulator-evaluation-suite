"""events-long-and-pattern-withholds-events-missing-only-its-last-field."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'events-long-and-pattern-withholds-events-missing-only-its-last-field'
GROUP = 'eventing'
SERVICES = ['events', 'sqs']

_FIELDS = 64
_DETAIL_TYPE = 'ledger.entry.posted'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _field_values(token: str) -> dict:
    """One distinct required value per detail field, keyed f00..f63."""
    return {f"f{i:02d}": f"{token}-v{i:02d}" for i in range(_FIELDS)}


def _drain(sqs, url: str) -> list:
    """Every message body one receive returns, deleted after reading."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    bodies = []
    for m in got.get("Messages", []):
        bodies.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


def _collect_until(sqs, url: str, marker: str, budget_s: float = 120.0):
    """``(seconds, bodies)`` once a body carrying ``marker`` has arrived; raises at the budget."""
    start = time.monotonic()
    seen: list = []
    while True:
        seen.extend(_drain(sqs, url))
        if any(b["detail"]["marker"] == marker for b in seen):
            return time.monotonic() - start, seen
        if time.monotonic() - start > budget_s:
            markers = sorted({b["detail"]["marker"] for b in seen})
            raise AssertionError(f"no {marker!r} event arrived in {budget_s}s; saw {markers!r}")
        time.sleep(1)


def _collect_for(sqs, url: str, window_s: float) -> list:
    """Every body that arrives over ``window_s`` seconds."""
    deadline = time.monotonic() + window_s
    seen: list = []
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, url))
    return seen


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A 64-field pattern ANDs every field: an event differing only in the last field, or lacking it,
    is withheld while the fully matching event from the same batch is delivered, and repairing that
    one field delivers it.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-xsvc-andbus-")
    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))

    queue = ctx.unique_name("sim2real-xsvc-andq-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    source = ctx.unique_name("sim2real.xsvc.ledger.")
    required = _field_values(ctx.unique_name("t"))
    pattern = json.dumps({
        "source": [source],
        "detail-type": [_DETAIL_TYPE],
        "detail": {k: [v] for k, v in required.items()},
    })
    rule = ctx.unique_name("sim2real-xsvc-andrule-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=pattern,
                               State="ENABLED", Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    stored = events.describe_rule(Name=rule, EventBusName=bus)["EventPattern"]
    assert json.loads(stored) == json.loads(pattern), (
        f"the stored pattern differs from the {len(pattern)}-character one sent: {stored[:200]!r}"
    )

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RuleSends",
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    put = events.put_targets(Rule=rule, EventBusName=bus,
                             Targets=[{"Id": "ledger-queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["ledger-queue"]),
        "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"the queue target was refused: {put['FailedEntries']!r}"

    last = f"f{_FIELDS - 1:02d}"
    wrong_last = dict(required, **{last: required[last] + "x"})
    no_last = {k: v for k, v in required.items() if k != last}

    def entry(marker: str, fields: dict) -> dict:
        return {"EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
                "Detail": json.dumps(dict(fields, marker=marker))}

    sent = events.put_events(Entries=[
        entry("full", required),
        entry("wrong-last", wrong_last),
        entry("no-last", no_last),
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    latency, seen = _collect_until(sqs, url, "full")
    # the fully matching event from the same batch bounds how long a wrongly matched one would take
    seen.extend(_collect_for(sqs, url, max(10.0, 3 * latency)))
    markers = sorted({b["detail"]["marker"] for b in seen})
    assert markers == ["full"], f"delivered markers were {markers!r}, expected only ['full']"
    full = next(b for b in seen if b["detail"]["marker"] == "full")
    assert {k: full["detail"][k] for k in required} == required, (
        f"the delivered detail lost fields: {sorted(set(required) - set(full['detail']))!r}"
    )
    assert full["source"] == source and full["detail-type"] == _DETAIL_TYPE, (
        f"delivered envelope was source={full['source']!r} detail-type={full['detail-type']!r}"
    )

    repaired = events.put_events(Entries=[entry("repaired", required)])
    assert repaired["FailedEntryCount"] == 0, f"PutEvents refused: {repaired['Entries']!r}"
    _, after = _collect_until(sqs, url, "repaired")
    late = sorted({b["detail"]["marker"] for b in after} - {"repaired"})
    assert late == [], f"withheld events arrived after the repair: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
