"""create-ops-item-open-dedup-string-repeat-rejected-and-emits-no-create-event."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ops-item-open-dedup-string-repeat-rejected-and-emits-no-create-event"
GROUP = "opscenter-events"
SERVICES = ["events", "ssm"]

_WARMUP_SOURCE = "sim2real.opsitem.dedup.warmup"
_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float, reserve_s: float = 60.0) -> float:
    """``cap_s`` limited by what the runner leaves this check, never below 20 s."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(20.0, min(cap_s, left - reserve_s))


def _refire_until(ctx, fire, arrived, what: str, attempts: int = 3, wait_s: float = 45.0) -> None:
    """Call ``fire(n)`` and poll ``arrived()``; delivery is best effort, so refire a bounded number of times."""
    for n in range(attempts):
        fire(n)
        stop = time.monotonic() + _budget(ctx, wait_s, reserve_s=30.0)
        while time.monotonic() < stop:
            if arrived():
                return
    raise AssertionError(f"{what} did not arrive after {attempts} attempts")


def _drain(sqs, url: str) -> list[dict]:
    """Receive, delete and decode what the queue holds now."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for msg in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        out.append(json.loads(msg["Body"]))
    return out


def _wait_for_rule(events, sqs, url: str, marker: str) -> None:
    """Send custom events matching the rule until one arrives, so the rule is known to route."""
    for _ in range(10):
        put = events.put_events(Entries=[{"Source": _WARMUP_SOURCE, "DetailType": "warmup",
                                          "Detail": json.dumps({"marker": marker})}])
        assert put["FailedEntryCount"] == 0, f"warm-up PutEvents failed: {put['Entries']!r}"
        stop = time.monotonic() + 8
        while time.monotonic() < stop:
            if any(e.get("source") == _WARMUP_SOURCE for e in _drain(sqs, url)):
                return
    raise AssertionError("the rule routed none of 10 warm-up events to its queue")


def _dedup(text: str) -> dict:
    return {"/aws/dedup": {"Type": "SearchableString", "Value": json.dumps({"dedupString": text})}}


def _listed(ssm, token: str) -> dict[str, str]:
    """``{OpsItemId: Title}`` of every OpsItem whose title contains ``token`` (4-20 chars)."""
    pages = ssm.get_paginator("describe_ops_items").paginate(OpsItemFilters=[
        {"Key": "Title", "Values": [token], "Operator": "Contains"}])
    return {s["OpsItemId"]: s["Title"] for p in pages for s in p["OpsItemSummaries"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateOpsItem repeating an open item's /aws/dedup string is refused with
    OpsItemAlreadyExistsException naming that item and emits no "OpsItem Create" event.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-working-deduplication.html
    """
    ssm = ctx.client("ssm")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-xsvc-oidedup-")
    marker = ctx.unique_name("warm-")
    shared = ctx.unique_name("queue backlog growing ")
    fresh = ctx.unique_name("queue consumer stalled ")
    first_title, repeat_title, other_title = (f"{stem} first", f"{stem} repeat", f"{stem} other")

    url = sqs.create_queue(QueueName=stem, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE_QUEUE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    pattern = {"$or": [
        {"source": ["aws.ssm"], "detail-type": ["OpsItem Create"],
         "detail": {"title": [{"prefix": stem}]}},
        {"source": [_WARMUP_SOURCE], "detail": {"marker": [marker]}},
    ]}
    rule_arn = events.put_rule(Name=stem, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=stem: events.delete_rule(Name=r),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    put = events.put_targets(Rule=stem, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=stem: events.remove_targets(Rule=r, Ids=["queue"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"the queue target was refused: {put['FailedEntries']!r}"
    _wait_for_rule(events, sqs, url, marker)

    common = {"Description": "Messages are waiting longer than the alarm threshold.",
              "Source": "sim2real", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
    first = ssm.create_ops_item(Title=first_title, OperationalData=_dedup(shared), **common)
    first_id = first["OpsItemId"]
    ctx.on_cleanup(_teardown(lambda i=first_id: ssm.delete_ops_item(OpsItemId=i),
                             "OpsItemNotFoundException"))
    assert re.fullmatch(r"oi-[0-9a-f]{12}", first_id), f"OpsItemId has {len(first_id)} chars"

    try:
        accepted = ssm.create_ops_item(Title=repeat_title, OperationalData=_dedup(shared), **common)
    except ClientError as exc:
        refusal = exc
    else:
        ctx.on_cleanup(_teardown(lambda i=accepted["OpsItemId"]: ssm.delete_ops_item(OpsItemId=i),
                                 "OpsItemNotFoundException"))
        raise AssertionError("a create repeating an open item's dedup string was accepted")
    error = refusal.response["Error"]
    # AWS appends a parenthesised request trailer that no run can predict.
    stated = error["Message"].partition(" (Service: ")[0]
    assert (error["Code"], stated) == (
        "OpsItemAlreadyExistsException", f"OpsItem already exists., existing opsitem id: {first_id}",
    ), f"the repeat was refused with {error['Code']!r}: {stated!r}"
    assert refusal.response.get("OpsItemId") == first_id, (
        "the refusal does not name the open item's id in its OpsItemId member")

    # Its legal neighbour, a fresh dedup string sent after the refusal, bounds the refused event.
    others: dict[str, str] = {}
    creates: dict[str, dict] = {}

    def fire(n: int) -> None:
        name = f"{other_title} {n + 1}"
        made = ssm.create_ops_item(Title=name, OperationalData=_dedup(f"{fresh} {n + 1}"), **common)
        ctx.on_cleanup(_teardown(lambda i=made["OpsItemId"]: ssm.delete_ops_item(OpsItemId=i),
                                 "OpsItemNotFoundException"))
        others[made["OpsItemId"]] = name

    def arrived() -> bool:
        # Keyed by the EventBridge event id: an at-least-once redelivery repeats it, a new event does not.
        creates.update({e["id"]: e["detail"] for e in _drain(sqs, url)
                        if e.get("detail-type") == "OpsItem Create"})
        return any(d["ops-item-id"] in others for d in creates.values())

    _refire_until(ctx, fire, arrived, "an OpsItem Create event for a fresh dedup string")
    stop = time.monotonic() + 10
    while time.monotonic() < stop:
        arrived()
    accepted = {first_id: first_title, **others}
    carried = sorted((d["ops-item-id"] in accepted, d["title"]) for d in creates.values())
    assert all(accepted.get(d["ops-item-id"]) == d["title"] for d in creates.values()), (
        f"create events carried (known id, title) {carried!r}; the refused repeat was emitted")
    per_item = [d["ops-item-id"] for d in creates.values()]
    repeated = sorted(accepted[i] for i in set(per_item) if per_item.count(i) > 1)
    assert not repeated, f"more than one distinct create event named the items titled {repeated!r}"
    assert any(i in others for i in per_item), "no create event named a fresh-dedup item"

    listed: dict[str, str] = {}
    stop = time.monotonic() + _budget(ctx, 60.0)
    while listed != accepted and time.monotonic() < stop:
        listed = _listed(ssm, stem[-12:])
        if listed != accepted:
            time.sleep(2)
    assert listed == accepted, (
        f"the titles list {sorted(listed.values())!r}; the refused repeat was stored")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
