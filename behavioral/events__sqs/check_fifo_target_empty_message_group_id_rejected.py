"""fifo-target-empty-message-group-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-target-empty-message-group-id-rejected"
GROUP = "eventing"
SERVICES = ["events", "sqs"]

_ARRIVAL_WAIT_S = 120.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` the call is refused with; a call that succeeds raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"PutTargets accepted the target: {out!r}")


def _stored(ev, rule: str, bus: str) -> dict:
    pages = ev.get_paginator("list_targets_by_rule").paginate(Rule=rule, EventBusName=bus)
    return {t["Id"]: t for page in pages for t in page["Targets"]}


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A FIFO queue target whose SqsParameters.MessageGroupId is empty is refused and not stored,
    while its one-character neighbour is stored and delivers into that message group.
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-xsvc-grpbus-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-xsvc-grprule-")
    rule_arn = ev.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"source": ["sim2real.group"]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-grp-") + ".fifo", tags={"sim2real": CHECK},
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})

    def _remove_stored() -> None:
        ids = sorted(_stored(ev, rule, bus))
        if ids:
            ev.remove_targets(Rule=rule, EventBusName=bus, Ids=ids)

    ctx.on_cleanup(_teardown(_remove_stored, "ResourceNotFoundException"))

    got = _refused(lambda: ev.put_targets(Rule=rule, EventBusName=bus, Targets=[
        {"Id": "empty-group", "Arn": queue_arn, "SqsParameters": {"MessageGroupId": ""}},
    ]))
    want = ("ValidationException", "Parameter(s) MessageGroupId not valid for target: empty-group.")
    assert got == want, f"an empty MessageGroupId was answered {got!r}, expected {want!r}"

    put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[
        {"Id": "one-char-group", "Arn": queue_arn, "SqsParameters": {"MessageGroupId": "g"}},
    ])
    assert put["FailedEntryCount"] == 0, f"a one-character MessageGroupId was refused: {put['FailedEntries']!r}"

    stored = _stored(ev, rule, bus)
    assert sorted(stored) == ["one-char-group"], f"the rule stores targets {sorted(stored)!r}"
    assert stored["one-char-group"].get("SqsParameters") == {"MessageGroupId": "g"}, (
        f"stored SqsParameters were {stored['one-char-group'].get('SqsParameters')!r}"
    )

    sent = ev.put_events(Entries=[{"EventBusName": bus, "Source": "sim2real.group",
                                   "DetailType": "group probe", "Detail": json.dumps({"n": 1})}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused the event: {sent['Entries']!r}"
    event_id = sent["Entries"][0]["EventId"]

    msgs: list = []
    deadline = time.monotonic() + _ARRIVAL_WAIT_S
    while not msgs and time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10,
                                   MessageSystemAttributeNames=["MessageGroupId"]).get("Messages", [])
    assert msgs, f"the event never reached the FIFO queue within {_ARRIVAL_WAIT_S}s"
    delivered = [(json.loads(m["Body"])["id"], m["Attributes"].get("MessageGroupId")) for m in msgs]
    assert delivered[0] == (event_id, "g"), (
        f"the queue received (id, group) {delivered!r}; expected the sent event in group 'g'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
