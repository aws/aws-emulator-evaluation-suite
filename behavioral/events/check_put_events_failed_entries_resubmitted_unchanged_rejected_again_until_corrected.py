"""put-events-failed-entries-resubmitted-unchanged-rejected-again-until-corrected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-failed-entries-resubmitted-unchanged-rejected-again-until-corrected"
GROUP = "put-events"
SERVICES = ["events"]

_TAG = [{"Key": "sim2real", "Value": "put-events-resubmit"}]
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_LONG_TYPE = "t" * 129
_TYPE_REFUSAL = (
    "InvalidArgument",
    "Parameter DetailType is not valid. Reason: DetailType can't have more than 128 characters.",
)
_DETAIL_REFUSAL = ("MalformedDetail", "Detail is malformed.")
_DELIVERY_BUDGET_S = 150.0
_WARMUP = "warm-up"
_EVENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _outcomes(result: dict) -> list:
    """Per position: the EventId, or the (ErrorCode, ErrorMessage) pair of a refused entry."""
    return [
        (e["ErrorCode"], e.get("ErrorMessage")) if "ErrorCode" in e else e.get("EventId")
        for e in result["Entries"]
    ]


def _wait_until_routed(ctx, events, sqs, bus: str, source: str, url: str) -> None:
    """Send one warm-up entry at a time until one reaches ``url``, so the queue policy is in effect."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(20.0, min(120.0, left - 120.0))
    deadline = time.monotonic() + budget
    for _ in range(10):
        events.put_events(Entries=[
            {"EventBusName": bus, "Source": source, "DetailType": _WARMUP, "Detail": "{}"}
        ])
        resend_at = time.monotonic() + 12.0
        while time.monotonic() < resend_at:
            resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
            msgs = resp.get("Messages", [])
            for m in msgs:
                sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            if any(json.loads(m["Body"]).get("detail-type") == _WARMUP for m in msgs):
                return
            if time.monotonic() > deadline:
                raise AssertionError(f"no warm-up entry reached the queue on {bus!r} in {budget:.0f}s")
    raise AssertionError(f"no warm-up entry reached the queue on {bus!r} after 10 sends")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Entries PutEvents refuses are refused again, code for code, when resubmitted unchanged, and
    once corrected are accepted under new EventIds; the consumer gets each event exactly by the
    EventId of the call that accepted it, and no refused version of an entry ever arrives.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-resubmit-")
    events.create_event_bus(Name=bus, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    source = ctx.unique_name("sim2real.resubmit.")
    rule = ctx.unique_name("sim2real-resubmit-r-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, Tags=_TAG,
                               EventPattern=json.dumps({"source": [source]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-resubmit-q-"),
                           tags={"sim2real": "put-events-resubmit"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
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
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["q"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    _wait_until_routed(ctx, events, sqs, bus, source, url)

    def entry(marker: str, detail_type: str = "ledger", detail: str | None = None) -> dict:
        body = json.dumps({"marker": marker}) if detail is None else detail
        return {"EventBusName": bus, "Source": source, "DetailType": detail_type, "Detail": body}

    # The refused entries sit between accepted ones; m3's Detail is cut short of its closing brace.
    batch = [
        entry("m0"),
        entry("m1", detail_type=_LONG_TYPE),
        entry("m2"),
        entry("m3", detail=json.dumps({"marker": "m3"})[:-1]),
        entry("m4"),
    ]
    first = events.put_events(Entries=batch)
    got = _outcomes(first)
    assert len(got) == 5, f"{len(got)} result entries for 5 sent: {got!r}"
    assert got[1] == _TYPE_REFUSAL and got[3] == _DETAIL_REFUSAL, f"first call outcomes: {got!r}"
    assert all(isinstance(got[i], str) and _EVENT_ID.fullmatch(got[i]) for i in (0, 2, 4)), (
        f"first call outcomes: {got!r}, expected UUID EventIds at 0, 2 and 4"
    )
    assert first["FailedEntryCount"] == 2, f"FailedEntryCount {first['FailedEntryCount']!r} for {got!r}"

    # The documented handler: resend exactly the entries that carry an ErrorCode, unchanged.
    failed = [batch[i] for i, e in enumerate(first["Entries"]) if "ErrorCode" in e]
    again = events.put_events(Entries=failed)
    assert _outcomes(again) == [_TYPE_REFUSAL, _DETAIL_REFUSAL], (
        f"resubmitting the refused entries unchanged answered {_outcomes(again)!r}"
    )
    assert again["FailedEntryCount"] == 2, f"FailedEntryCount on the unchanged resubmit: {again['FailedEntryCount']!r}"

    fixed = events.put_events(Entries=[entry("m1"), entry("m3")])
    redo = _outcomes(fixed)
    redo_ok = all(isinstance(x, str) and _EVENT_ID.fullmatch(x) for x in redo)
    assert fixed["FailedEntryCount"] == 0 and redo_ok, (
        f"the corrected entries answered {redo!r} with FailedEntryCount {fixed['FailedEntryCount']!r}"
    )
    expected = {"m0": got[0], "m1": redo[0], "m2": got[2], "m3": redo[1], "m4": got[4]}
    assert len(set(expected.values())) == 5, f"EventIds are not distinct per event: {expected!r}"

    seen: dict[str, set] = {}
    delivered: list[dict] = []

    def drain() -> None:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
        for m in resp.get("Messages", []):
            ev = json.loads(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            if ev.get("detail-type") == _WARMUP:
                continue
            delivered.append(ev)
            seen.setdefault(ev.get("detail", {}).get("marker"), set()).add(ev.get("id"))

    left = ctx.time_left()
    budget = _DELIVERY_BUDGET_S if left is None else max(20.0, min(_DELIVERY_BUDGET_S, left - 60.0))
    start = time.monotonic()
    while not set(expected) <= set(seen):
        drain()
        if time.monotonic() - start > budget:
            raise AssertionError(f"after {budget:.0f}s only markers {sorted(map(str, seen))} arrived")
    latency = time.monotonic() - start

    # A refused entry that was wrongly ingested would arrive late: hold the queue for 3x the delivery.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        drain()

    by_marker = {k: sorted(v) for k, v in seen.items()}
    assert by_marker == {k: [v] for k, v in expected.items()}, (
        f"delivered EventIds by marker {by_marker!r}, expected {expected!r}"
    )
    types = sorted({ev.get("detail-type") for ev in delivered})
    assert types == ["ledger"], f"delivered detail-types {types!r}; a refused entry was ingested"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
