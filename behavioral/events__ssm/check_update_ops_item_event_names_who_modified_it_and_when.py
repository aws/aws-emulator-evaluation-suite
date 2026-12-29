"""update-ops-item-event-names-who-modified-it-and-when."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-ops-item-event-names-who-modified-it-and-when"
GROUP = "opscenter-events"
SERVICES = ["events", "ssm"]

_WARMUP_SOURCE = "sim2real.opsitem.warmup"
_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_UPDATE_FIELDS = {
    "created-by", "created-time", "modified-by", "modified-time", "source", "status",
    "ops-item-id", "title", "ops-item-type", "description",
}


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


_SKEW = timedelta(seconds=5)


def _instant(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Updating an OpsItem emits an "OpsItem Update" event whose detail adds modified-by and
    modified-time to the create fields, agreeing with the item's LastModifiedBy and LastModifiedTime.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-event-examples.html
    """
    ssm = ctx.client("ssm")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-xsvc-oiupd-")
    title = f"{stem} disk usage above threshold"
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

    made = ssm.create_ops_item(Title=title, Description="Volume is 91% full.", Source="sim2real",
                               Priority=3, Tags=[{"Key": "sim2real", "Value": CHECK}])
    item_id = made["OpsItemId"]
    ctx.on_cleanup(_teardown(lambda i=item_id: ssm.delete_ops_item(OpsItemId=i),
                             "OpsItemNotFoundException"))
    assert re.fullmatch(r"oi-[0-9a-f]{12}", item_id), f"OpsItemId has {len(item_id)} chars"
    assert re.fullmatch(
        rf"arn:[^:]+:ssm:{re.escape(ctx.region)}:{ctx.account}:opsitem/{item_id}",
        made["OpsItemArn"]), "the OpsItemArn does not name this region, account and item"

    as_created = ssm.get_ops_item(OpsItemId=item_id)["OpsItem"]["LastModifiedTime"]
    # Keeps the update's modified-time distinguishable from the create's at whole-second precision.
    time.sleep(2)

    sent: list[str] = []
    window: dict[str, tuple[datetime, datetime]] = {}
    seen: list[dict] = []

    def fire(n: int) -> None:
        sent.append(f"Old logs rotated, pass {n + 1}; volume is 64% full.")
        before = datetime.now(timezone.utc)
        ssm.update_ops_item(OpsItemId=item_id, Description=sent[-1], Status="InProgress")
        window[sent[-1]] = (before, datetime.now(timezone.utc))

    def arrived() -> bool:
        seen.extend(e for e in _drain(sqs, url) if e.get("detail-type") == "OpsItem Update")
        return bool(seen)

    _refire_until(ctx, fire, arrived, "an OpsItem Update event")

    stored = ssm.get_ops_item(OpsItemId=item_id)["OpsItem"]
    for event in seen:
        detail = event["detail"]
        assert (event["source"], event["account"], event["region"]) == (
            "aws.ssm", ctx.account, ctx.region), "the event names another source, account or region"
        assert event["resources"] == [made["OpsItemArn"]], (
            f"the event names {len(event['resources'])} resource(s), not the OpsItem's ARN")
        assert set(detail) == _UPDATE_FIELDS, f"update detail fields were {sorted(detail)!r}"
        got = (detail["ops-item-id"], detail["title"], detail["status"], detail["ops-item-type"],
               detail["source"])
        assert got == (item_id, title, "InProgress", "/aws/issue", "sim2real"), (
            f"update detail described {got[1:]!r}")
        assert detail["description"] in sent, (
            f"the event's description {detail['description']!r} is none of the updates sent")
        assert detail["modified-by"] == stored["LastModifiedBy"], (
            "the event's modified-by differs from the item's LastModifiedBy")
        assert detail["created-by"] == stored["CreatedBy"], (
            "the event's created-by differs from the item's CreatedBy")
        assert re.fullmatch(rf"arn:[^:]+:(iam|sts)::{ctx.account}:.+", detail["modified-by"]), (
            "modified-by is not a principal ARN of this account")
        modified = _instant(detail["modified-time"])
        created = _instant(detail["created-time"])
        assert modified > created and modified > as_created, (
            f"modified-time {detail['modified-time']!r} is not later than the create's "
            f"created-time {detail['created-time']!r} and LastModifiedTime")
        before, after = window[detail["description"]]
        assert before - _SKEW <= modified <= after + _SKEW, (
            f"modified-time {detail['modified-time']!r} falls outside the update call that sent "
            f"its description, {before.isoformat()} to {after.isoformat()} (5 s skew allowed)")
        if detail["description"] == sent[-1]:
            drift = abs((modified - stored["LastModifiedTime"]).total_seconds())
            assert drift <= 5, (
                f"the last update's modified-time is {drift:.1f}s from LastModifiedTime")
        drift = abs((created - stored["CreatedTime"]).total_seconds())
        assert drift <= 5, f"created-time is {drift:.1f}s away from the item's CreatedTime"
    assert (stored["Status"], stored["Description"]) == ("InProgress", sent[-1]), (
        f"the stored item reads {stored['Status']!r} / {stored['Description']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
