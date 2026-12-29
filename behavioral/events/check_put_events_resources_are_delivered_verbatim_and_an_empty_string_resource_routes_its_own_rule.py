"""put-events-resources-are-delivered-verbatim-and-an-empty-string-resource-routes-its-own-rule."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-resources-are-delivered-verbatim-and-an-empty-string-resource-routes-its-own-rule"
GROUP = "event-resources"
SERVICES = ["events"]

_MARK = {"Key": "sim2real", "Value": "put-events-resources"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pull(sqs, url: str) -> list[dict]:
    """One short receive; every message is deleted and returned as its parsed envelope."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    envelopes = []
    for msg in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        envelopes.append(json.loads(msg["Body"]))
    return envelopes


def _routed_queue(ctx, events, sqs, bus: str, pattern: dict) -> str:
    """A queue that a new rule on ``bus`` with ``pattern`` delivers to; returns its URL."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-evres-")[:80],
                           tags={_MARK["Key"]: _MARK["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-evres-")[:64]
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, Tags=[_MARK],
                               EventPattern=json.dumps(pattern))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    added = events.put_targets(Rule=rule, EventBusName=bus,
                               Targets=[{"Id": "inbox", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, EventBusName=bus,
                                                                  Ids=["inbox"]),
                             "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    return url


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Resources is free-form: values that are not ARNs, the empty string, repeats and long lists
    arrive in the envelope exactly as sent, and a rule on an empty-string resource routes only the
    event that lists one, not the event with no resources.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.evres.")

    bus = ctx.unique_name("sim2real-evres-")[:64]
    events.create_event_bus(Name=bus, Tags=[_MARK])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    all_url = _routed_queue(ctx, events, sqs, bus, {"source": [source]})
    blank_url = _routed_queue(ctx, events, sqs, bus, {"source": [source], "resources": [""]})

    # New rules may not route at once: resend until each rule has delivered a readiness entry.
    latency = None
    for attempt in range(8):
        sent_at = time.monotonic()
        ready = events.put_events(Entries=[{
            "EventBusName": bus, "Source": source, "DetailType": "readiness",
            "Resources": [""], "Detail": json.dumps({"tag": "ready"})}])
        assert ready["FailedEntryCount"] == 0, f"the readiness entry failed: {ready['Entries']!r}"
        seen_all = seen_blank = False
        while time.monotonic() - sent_at < 15 and not (seen_all and seen_blank):
            seen_all |= any(e["detail-type"] == "readiness" for e in _pull(sqs, all_url))
            seen_blank |= any(e["detail-type"] == "readiness" for e in _pull(sqs, blank_url))
        if seen_all and seen_blank:
            latency = time.monotonic() - sent_at
            break
        assert attempt < 7, (
            f"readiness not delivered in 8 attempts: source rule {seen_all}, "
            f"empty-resource rule {seen_blank}"
        )

    plan = {
        "not-arn": ["order-7", "sim2real:not:an:arn"],
        "blank": [""],
        "repeated": ["same", "other", "same"],
        "many": [f"item-{i:03d}" for i in range(60)],
        "none": [],
    }
    started = time.monotonic()
    resp = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "graded", "Resources": resources,
         "Detail": json.dumps({"tag": tag})}
        for tag, resources in plan.items()])
    assert resp["FailedEntryCount"] == 0, f"an entry failed: {resp['Entries']!r}"
    ids = {r["EventId"]: tag for tag, r in zip(plan, resp["Entries"])}
    assert len(ids) == len(plan), f"EventIds are not distinct: {resp['Entries']!r}"

    everything: dict[str, dict] = {}
    blank_only: dict[str, dict] = {}

    def collect() -> None:
        for env in _pull(sqs, all_url):
            if env["id"] in ids:
                everything[ids[env["id"]]] = env
        for env in _pull(sqs, blank_url):
            if env["id"] in ids:
                blank_only[ids[env["id"]]] = env

    while not (set(everything) == set(plan) and "blank" in blank_only):
        assert time.monotonic() - started < 120, (
            f"within 120 s the source rule delivered {sorted(everything)!r} and the "
            f"empty-resource rule {sorted(blank_only)!r}"
        )
        collect()
    graded_latency = time.monotonic() - started

    for tag, resources in plan.items():
        got = everything[tag]["resources"]
        assert got == resources, f"entry {tag} sent Resources {resources!r} and arrived with {got!r}"
    assert blank_only["blank"]["resources"] == [""], (
        f"the empty-resource rule delivered resources {blank_only['blank']['resources']!r}"
    )

    # Only the entry listing an empty string may reach the empty-resource rule.
    window_end = time.monotonic() + max(10.0, 3 * latency, 3 * graded_latency)
    while time.monotonic() < window_end:
        collect()
    assert sorted(blank_only) == ["blank"], (
        f"the empty-resource rule delivered {sorted(blank_only)!r}, expected only the blank entry"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
