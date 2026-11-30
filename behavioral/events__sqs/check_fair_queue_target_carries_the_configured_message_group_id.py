"""fair-queue-target-carries-the-configured-message-group-id."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fair-queue-target-carries-the-configured-message-group-id"
GROUP = "sqs-parameters"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.fair.group"
_TENANT = "sim2real-tenant-blue"


def _gone(undo, *missing: str):
    """Cleanup running ``undo``; only the listed not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _collect(sqs, url: str, want: set, budget_s: float = 120.0) -> dict:
    """Receive until every marker in ``want`` arrived; map marker -> (event id, MessageGroupId)."""
    stop = time.monotonic() + budget_s
    found: dict = {}
    while time.monotonic() < stop and not want <= set(found):
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["MessageGroupId"],
        )
        for msg in got.get("Messages", []):
            body = json.loads(msg["Body"])
            mark = body.get("detail", {}).get("marker")
            found[mark] = (body.get("id"), msg.get("Attributes", {}).get("MessageGroupId"))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    missing = want - set(found)
    assert not missing, f"markers {sorted(missing)!r} never reached the queue in {budget_s}s; got {found!r}"
    return found


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A standard (fair) queue target with SqsParameters.MessageGroupId receives every matched
    event tagged with that message group, so the queue's fairness grouping follows the target.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-fair-bus-")
    rule = ctx.unique_name("sim2real-xsvc-fair-rule-")
    queue = ctx.unique_name("sim2real-xsvc-fair-q-")

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                         "ResourceNotFoundException"))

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

    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "fair-queue", "Arn": queue_arn, "SqsParameters": {"MessageGroupId": _TENANT},
    }])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(_gone(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["fair-queue"]),
                         "ResourceNotFoundException"))

    listed = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert [t.get("SqsParameters") for t in listed] == [{"MessageGroupId": _TENANT}], (
        f"ListTargetsByRule returned SqsParameters {[t.get('SqsParameters') for t in listed]!r}"
    )

    markers = [ctx.unique_name("fair-a-"), ctx.unique_name("fair-b-")]
    sent = events.put_events(Entries=[
        {"EventBusName": bus, "Source": _SOURCE, "DetailType": "FairProbe",
         "Detail": json.dumps({"marker": m})}
        for m in markers
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
    ids = {m: e["EventId"] for m, e in zip(markers, sent["Entries"])}

    found = _collect(sqs, url, set(markers))
    for m in markers:
        event_id, group = found[m]
        assert event_id == ids[m], f"marker {m!r} arrived in event {event_id!r}, sent as {ids[m]!r}"
        assert group == _TENANT, (
            f"the message for {m!r} carried MessageGroupId {group!r}, expected {_TENANT!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
