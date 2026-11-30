"""create-ops-item-emits-an-ops-item-create-event-describing-it."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ops-item-emits-an-ops-item-create-event-describing-it"
GROUP = "opscenter-events"
SERVICES = ["events", "ssm"]

_PROBE_SOURCE = "app.opsitem.probe"


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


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


def _pull(sqs, url: str) -> list[dict]:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


def _await_routing(events, sqs, url: str, source: str, probe: str) -> None:
    """Send probe events until one reaches ``url``: a rule routes only once it has propagated."""
    for _ in range(10):
        sent = events.put_events(Entries=[{"Source": source, "DetailType": "Probe",
                                           "Detail": json.dumps({"probe": probe})}])
        assert sent["FailedEntryCount"] == 0, f"probe put_events failed: {sent['Entries']!r}"
        until = time.monotonic() + 10
        while time.monotonic() < until:
            if any(e.get("source") == source for e in _pull(sqs, url)):
                return
    raise AssertionError("no probe event reached the queue through its rule after 10 sends")


def _wait_for(ctx, sqs, url: str, seen: list[dict], match, what: str) -> dict:
    deadline = time.monotonic() + max(20.0, min(150.0, _time_left(ctx) - 60))
    while True:
        hits = [e for e in seen if match(e)]
        if hits:
            return hits[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never reached the queue; it received {seen!r}")
        seen.extend(_pull(sqs, url))


@tags("axis:happy-path", "cap:c1", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """Creating an OpsItem emits an aws.ssm "OpsItem Create" event whose detail carries the item's
    id, title, description, default /aws/issue type, Open status, creator and creation time.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-event-examples.html
    """
    ssm = ctx.client("ssm")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-oi-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    title = ctx.unique_name("disk usage above threshold ")
    probe = ctx.unique_name("probe-")
    rule = ctx.unique_name("sim2real-xsvc-oi-")
    pattern = {"$or": [
        {"source": ["aws.ssm"], "detail-type": ["OpsItem Create"], "detail": {"title": [title]}},
        {"source": [_PROBE_SOURCE], "detail": {"probe": [probe]}},
    ]}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["inbox"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"put_targets failed: {put['FailedEntries']!r}"

    _await_routing(events, sqs, url, _PROBE_SOURCE, probe)
    seen: list[dict] = []

    description = "Free space on the data volume fell below ten percent."
    created = ssm.create_ops_item(
        Title=title, Description=description, Source="storage-monitor", Priority=3, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    item_id = created["OpsItemId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_ops_item(OpsItemId=item_id),
                             "OpsItemNotFoundException"))

    event = _wait_for(ctx, sqs, url, seen, lambda e: e.get("source") == "aws.ssm",
                      "the OpsItem Create event")
    stored = ssm.get_ops_item(OpsItemId=item_id)["OpsItem"]
    detail = event["detail"]
    assert event["detail-type"] == "OpsItem Create", f"detail-type was {event['detail-type']!r}"
    assert event["resources"] == [created["OpsItemArn"]], (
        f"event resources were {event['resources']!r}, expected only the OpsItem's ARN"
    )
    assert event["account"] == ctx.account and event["region"] == ctx.region, (
        f"event account/region were {event['account']!r}/{event['region']!r}"
    )
    expected = {"ops-item-id": item_id, "title": title, "description": description,
                "ops-item-type": "/aws/issue", "status": "Open", "created-by": caller_arn}
    got = {k: detail.get(k) for k in expected}
    assert got == expected, f"event detail fields were {got!r}, expected {expected!r}"
    assert stored["Status"] == "Open" and stored["Title"] == title, (
        f"the stored OpsItem reads status {stored['Status']!r}, title match {stored['Title'] == title}"
    )
    stamp = datetime.datetime.fromisoformat(detail["created-time"].replace("Z", "+00:00"))
    drift = abs((stamp - stored["CreatedTime"]).total_seconds())
    assert drift < 60, (
        f"event created-time {detail['created-time']!r} is {drift:.1f}s from the stored "
        f"CreatedTime {stored['CreatedTime'].isoformat()!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
