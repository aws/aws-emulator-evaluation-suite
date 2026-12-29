"""ops-item-update-rule-matching-resolved-status-withholds-the-in-progress-update."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ops-item-update-rule-matching-resolved-status-withholds-the-in-progress-update"
GROUP = "opscenter-events"
SERVICES = ["events", "ssm"]

_WARMUP_SOURCE = "sim2real.opsitem.status.warmup"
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


def _routed_queue(ctx, events, sqs, name: str, pattern: dict) -> str:
    """A queue fed by its own rule on the default bus, returned once a warm-up event arrives."""
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    marker = ctx.unique_name("warm-")
    full = {"$or": [pattern, {"source": [_WARMUP_SOURCE], "detail": {"marker": [marker]}}]}
    rule_arn = events.put_rule(Name=name, EventPattern=json.dumps(full), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=name: events.delete_rule(Name=r),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    put = events.put_targets(Rule=name, Targets=[{"Id": "queue", "Arn": arn}])
    ctx.on_cleanup(_teardown(lambda r=name: events.remove_targets(Rule=r, Ids=["queue"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"the queue target was refused: {put['FailedEntries']!r}"
    for _ in range(10):
        sent = events.put_events(Entries=[{"Source": _WARMUP_SOURCE, "DetailType": "warmup",
                                           "Detail": json.dumps({"marker": marker})}])
        assert sent["FailedEntryCount"] == 0, f"warm-up PutEvents failed: {sent['Entries']!r}"
        stop = time.monotonic() + 8
        while time.monotonic() < stop:
            if any(e.get("source") == _WARMUP_SOURCE for e in _drain(sqs, url)):
                return url
    raise AssertionError(f"rule {name[-12:]} routed none of 10 warm-up events to its queue")


def _statuses(sqs, url: str, item_id: str) -> set[str]:
    return {e["detail"]["status"] for e in _drain(sqs, url)
            if e.get("detail-type") == "OpsItem Update" and e["detail"].get("ops-item-id") == item_id}


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """A rule matching OpsItem Update events on detail.status Resolved receives the resolving update
    and never the InProgress one, which a rule on the same item without the status match receives.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-event-examples.html
    """
    ssm = ctx.client("ssm")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-xsvc-oistat-")
    title = f"{stem} nightly backup missed"

    base = {"source": ["aws.ssm"], "detail-type": ["OpsItem Update"], "detail": {"title": [title]}}
    every_url = _routed_queue(ctx, events, sqs, f"{stem}-all", base)
    resolved_only = {**base, "detail": {"title": [title], "status": ["Resolved"]}}
    resolved_url = _routed_queue(ctx, events, sqs, f"{stem}-res", resolved_only)

    item_id = ssm.create_ops_item(Title=title, Description="The 02:00 backup did not start.",
                                  Source="sim2real", Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "OpsItemId"]
    ctx.on_cleanup(_teardown(lambda i=item_id: ssm.delete_ops_item(OpsItemId=i),
                             "OpsItemNotFoundException"))
    assert re.fullmatch(r"oi-[0-9a-f]{12}", item_id), f"OpsItemId has {len(item_id)} chars"

    every: set[str] = set()
    resolved: set[str] = set()

    def observe() -> None:
        every.update(_statuses(sqs, every_url, item_id))
        resolved.update(_statuses(sqs, resolved_url, item_id))

    def working(n: int) -> None:
        ssm.update_ops_item(OpsItemId=item_id, Status="InProgress",
                            Description=f"Backup rerun started, pass {n + 1}.")

    def resolving(n: int) -> None:
        ssm.update_ops_item(OpsItemId=item_id, Status="Resolved",
                            Description=f"Backup rerun finished, pass {n + 1}.")

    _refire_until(ctx, working, lambda: observe() or "InProgress" in every,
                  "the InProgress update at the unfiltered rule")
    _refire_until(ctx, resolving, lambda: observe() or {"Resolved"} <= every & resolved,
                  "the Resolved update at both rules")
    assert every == {"InProgress", "Resolved"}, f"the unfiltered rule saw statuses {sorted(every)!r}"
    assert resolved == {"Resolved"}, (
        f"the Resolved-only rule saw statuses {sorted(resolved)!r}, expected only Resolved")

    stored = ssm.get_ops_item(OpsItemId=item_id)["OpsItem"]
    assert stored["Status"] == "Resolved", f"the item reads status {stored['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
