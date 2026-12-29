"""put-events-detail-integer-one-past-int64-range-rejected."""
from __future__ import annotations

import decimal
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-detail-integer-one-past-int64-range-rejected"
GROUP = "put-events"
SERVICES = ["events"]

INT64_MAX = 2**63 - 1
INT64_MIN = -(2**63)
DETAIL_TYPE = "LedgerTotal"
EVENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure other than the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain(sqs, url: str) -> list[dict]:
    """Every envelope one receive returns, parsed with exact integers; each is deleted."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    out = []
    for msg in got.get("Messages", []):
        out.append(json.loads(msg["Body"], parse_float=decimal.Decimal))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutEvents takes Detail integers from -2^63 to 2^63-1: in one batch the two bounds are
    accepted and delivered exact, while one past either bound fails only that entry as
    MalformedDetail and reaches no target.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutEvents.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.int64.")
    bus = ctx.unique_name("sim2real-int64-bus-")
    rule = ctx.unique_name("sim2real-int64-rule-")
    queue = ctx.unique_name("sim2real-int64-q-")

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    rule_arn = events.put_rule(Name=rule, EventBusName=bus,
                               EventPattern=json.dumps({"source": [source]}),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "ledger", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus,
                                                           Ids=["ledger"]),
                             "ResourceNotFoundException"))

    values = [("max", INT64_MAX), ("over_max", INT64_MAX + 1),
              ("min", INT64_MIN), ("under_min", INT64_MIN - 1)]
    entries = [{"EventBusName": bus, "Source": source, "DetailType": DETAIL_TYPE,
                "Detail": '{"slot": "%s", "total": %d}' % (slot, value)} for slot, value in values]
    resp = events.put_events(Entries=entries)
    results = resp["Entries"]
    assert len(results) == len(entries), f"{len(results)} results for {len(entries)} entries: {resp!r}"
    assert resp["FailedEntryCount"] == 2, f"FailedEntryCount {resp['FailedEntryCount']!r}: {results!r}"
    for index in (1, 3):
        got = (results[index].get("ErrorCode"), results[index].get("ErrorMessage"))
        assert got == ("MalformedDetail", "Detail is malformed."), (
            f"{values[index][0]} entry, {values[index][1]}, answered {results[index]!r}")
        assert "EventId" not in results[index], f"refused entry carries an id: {results[index]!r}"
    accepted = {}
    for index in (0, 2):
        event_id = results[index].get("EventId")
        assert isinstance(event_id, str) and EVENT_ID.fullmatch(event_id) and (
            "ErrorCode" not in results[index]), (
            f"{values[index][0]} entry, {values[index][1]}, was not accepted with a UUID id: "
            f"{results[index]!r}")
        accepted[event_id] = values[index]
    assert len(accepted) == 2, f"the two accepted entries share an id: {results!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(30.0, min(120.0, left - 60)))
    seen: dict[str, dict] = {}
    while not set(accepted) <= set(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"accepted ids {sorted(accepted)} not all delivered; saw {seen!r}")
        for env in _drain(sqs, url):
            seen[env["id"]] = env

    # A later event on the same rule and target bounds the wait for any refused entry's delivery.
    marker = events.put_events(Entries=[{"EventBusName": bus, "Source": source,
                                         "DetailType": DETAIL_TYPE,
                                         "Detail": '{"slot": "marker", "total": 0}'}])
    assert marker["FailedEntryCount"] == 0, f"the marker entry was refused: {marker!r}"
    marker_id = marker["Entries"][0].get("EventId")
    assert isinstance(marker_id, str) and EVENT_ID.fullmatch(marker_id) and (
        marker_id not in accepted), f"marker EventId shape: {marker!r}"
    while marker_id not in seen:
        if time.monotonic() > deadline:
            raise AssertionError(f"the marker event never arrived; saw {sorted(seen)}")
        for env in _drain(sqs, url):
            seen[env["id"]] = env

    for event_id, (slot, value) in accepted.items():
        detail = seen[event_id]["detail"]
        assert detail == {"slot": slot, "total": value}, (
            f"{slot} event delivered detail {detail!r}, sent total {value}")
    strays = [env for env in seen.values() if env["id"] not in accepted and env["id"] != marker_id]
    assert strays == [], f"events other than the accepted ones arrived: {strays!r}"

    resent = events.put_events(Entries=[entries[0], entries[2]])
    assert resent["FailedEntryCount"] == 0, f"the in-range entries resent alone: {resent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
