"""update-ops-item-priority-outside-one-to-five-rejected-and-emits-no-update-event."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-ops-item-priority-outside-one-to-five-rejected-and-emits-no-update-event"
GROUP = "opscenter-events"
SERVICES = ["events", "ssm"]

_WARMUP_SOURCE = "sim2real.opsitem.priority.warmup"
_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_PREFIX = "1 validation error detected: Value at 'priority' failed to satisfy constraint: "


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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; an accepted call raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but was accepted: {answer!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateOpsItem with Priority 6 or 0 is refused, leaves the item unchanged and emits no
    "OpsItem Update" event, while the updates at Priority 1 and 5 are stored and emitted.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_UpdateOpsItem.html
    """
    ssm = ctx.client("ssm")
    # The SDK refuses a priority below 1 locally; this client lets the service judge it.
    ssm_unchecked = ctx.client("ssm", config=Config(parameter_validation=False))
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-xsvc-oiprio-")
    title = f"{stem} certificate renewal overdue"
    marker = ctx.unique_name("warm-")

    url = sqs.create_queue(QueueName=stem, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE_QUEUE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    pattern = {"$or": [
        {"source": ["aws.ssm"], "detail-type": ["OpsItem Update"], "detail": {"title": [title]}},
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

    original = "Renewal job has not run for 30 days."
    item_id = ssm.create_ops_item(Title=title, Description=original, Source="sim2real", Priority=3,
                                  Tags=[{"Key": "sim2real", "Value": CHECK}])["OpsItemId"]
    ctx.on_cleanup(_teardown(lambda i=item_id: ssm.delete_ops_item(OpsItemId=i),
                             "OpsItemNotFoundException"))
    assert re.fullmatch(r"oi-[0-9a-f]{12}", item_id), f"OpsItemId has {len(item_id)} chars"

    above = "Raised past the top priority."
    got = _refused(lambda: ssm.update_ops_item(OpsItemId=item_id, Priority=6, Description=above))
    assert got == ("ValidationException", _PREFIX + "Member must have value less than or equal to 5"), (
        f"Priority 6 was refused with {got!r}")
    below = "Lowered past the bottom priority."
    got = _refused(lambda: ssm_unchecked.update_ops_item(OpsItemId=item_id, Priority=0,
                                                         Description=below))
    assert got == ("ValidationException", _PREFIX + "Member must have value greater than or equal to 1"), (
        f"Priority 0 was refused with {got!r}")

    unchanged = ssm.get_ops_item(OpsItemId=item_id)["OpsItem"]
    assert (unchanged["Priority"], unchanged["Description"]) == (3, original), (
        f"after the refusals the item reads priority {unchanged['Priority']!r}, "
        f"description {unchanged['Description']!r}")

    # The legal neighbours of both bounds, sent after the refusals: their events bound the refused ones'.
    described: set[str] = set()
    accepted: dict[int, list[str]] = {5: [], 1: []}

    def collect() -> None:
        described.update(e["detail"]["description"] for e in _drain(sqs, url)
                         if e.get("detail-type") == "OpsItem Update")

    for priority in (5, 1):
        def fire(n: int, p: int = priority) -> None:
            accepted[p].append(f"Set to priority {p}, pass {n + 1}.")
            ssm.update_ops_item(OpsItemId=item_id, Priority=p, Description=accepted[p][-1])

        def arrived(p: int = priority) -> bool:
            collect()
            return bool(described & set(accepted[p]))

        _refire_until(ctx, fire, arrived, f"an OpsItem Update event for priority {priority}")
    # A further short drain: an event from a refused update would have left before these.
    stop = time.monotonic() + 10
    while time.monotonic() < stop:
        collect()
    sent = set(accepted[5]) | set(accepted[1])
    assert described <= sent, (
        f"update events described {sorted(described - sent)!r}; a refused update was emitted")

    final = ssm.get_ops_item(OpsItemId=item_id)["OpsItem"]
    assert (final["Priority"], final["Description"]) == (1, accepted[1][-1]), (
        f"the item reads priority {final['Priority']!r}, description {final['Description']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
