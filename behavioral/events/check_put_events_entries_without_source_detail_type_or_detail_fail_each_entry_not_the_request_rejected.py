"""put-events-entries-without-source-detail-type-or-detail-fail-each-entry-not-the-request-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-entries-without-source-detail-type-or-detail-fail-each-entry-not-the-request-rejected"
GROUP = "put-events"
SERVICES = ["events"]

_TAG = {"Key": "purpose", "Value": "put-events-bare-entries"}
_SOURCE_MISSING = ("InvalidArgument",
                   "Parameter Source is not valid. Reason: Source is a required argument.")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _take(sqs, url: str) -> list[str]:
    """Receive, delete and return the ``mark`` of each event in one short poll of the queue."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    marks = []
    for msg in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        detail = json.loads(msg["Body"]).get("detail")
        marks.append(detail.get("mark", "<unmarked>") if isinstance(detail, dict) else "<unmarked>")
    return marks


def _results(resp) -> list[tuple]:
    return [(e.get("ErrorCode"), e.get("ErrorMessage"), "EventId" in e) for e in resp["Entries"]]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Entries carrying none of Source, DetailType and Detail fail one by one with HTTP 200, never as
    a refused request, and none reaches a rule matching every event while a valid sibling does.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name()[:64]
    bus_arn = events.create_event_bus(Name=bus, Tags=[_TAG])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=ctx.unique_name()[:80],
                           tags={_TAG["Key"]: _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule = ctx.unique_name()[:64]
    # Every event on this bus carries the caller's account, so the rule matches all of them.
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, Tags=[_TAG],
                               EventPattern=json.dumps({"account": [ctx.account]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["q"]),
                             "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"

    def valid(mark: str) -> dict:
        return {"EventBusName": bus_arn, "Source": "app.bare-entries", "DetailType": "bare",
                "Detail": json.dumps({"mark": mark})}

    # A new rule may take a moment to match; resend the warm-up until one copy arrives.
    seen: list[str] = []
    warm_by = time.monotonic() + 120
    while "warm" not in seen:
        assert time.monotonic() < warm_by, f"the warm-up entry never arrived in 120 s; saw {seen!r}"
        sent_at = time.monotonic()
        warm = events.put_events(Entries=[valid("warm")])
        assert warm["FailedEntryCount"] == 0, f"the warm-up entry failed: {warm['Entries']!r}"
        while "warm" not in seen and time.monotonic() - sent_at < 15:
            seen.extend(_take(sqs, url))
    latency = time.monotonic() - sent_at

    bare = [{"EventBusName": bus_arn},
            {"EventBusName": bus_arn, "Resources": ["resource-a"]},
            {"EventBusName": bus_arn, "Time": "2026-01-01T00:00:00Z"}]
    whole = events.put_events(Entries=bare)
    assert whole["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"a batch of bare entries answered HTTP {whole['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert whole["FailedEntryCount"] == len(bare), (
        f"FailedEntryCount was {whole['FailedEntryCount']!r} for {len(bare)} bare entries"
    )
    assert _results(whole) == [(*_SOURCE_MISSING, False)] * len(bare), (
        f"bare entries returned {whole['Entries']!r}"
    )

    mixed = events.put_events(Entries=[{"EventBusName": bus_arn}, valid("sibling"),
                                       {"EventBusName": bus_arn}])
    assert mixed["FailedEntryCount"] == 2, (
        f"FailedEntryCount was {mixed['FailedEntryCount']!r} for two bare entries and one valid"
    )
    assert _results(mixed) == [(*_SOURCE_MISSING, False), (None, None, True),
                               (*_SOURCE_MISSING, False)], (
        f"the mixed batch returned {mixed['Entries']!r}"
    )

    arrived: list[str] = []
    deadline = time.monotonic() + 120
    while "sibling" not in arrived:
        assert time.monotonic() < deadline, f"the valid sibling never arrived; saw {arrived!r}"
        arrived.extend(_take(sqs, url))
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        arrived.extend(_take(sqs, url))
    # A late copy of the warm-up is a legal redelivery; anything else came from a failed entry.
    assert set(arrived) <= {"sibling", "warm"}, f"the queue received {arrived!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
