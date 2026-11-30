"""input-paths-map-over-one-hundred-entries-rejected-while-one-hundred-render-into-the-message."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "input-paths-map-over-one-hundred-entries-rejected-while-one-hundred-render-into-the-message"
GROUP = "input-transformer"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.fanout"
_DETAIL_TYPE = "path-limit"


def _transformer(count: int) -> dict:
    keys = [f"p{i:03d}" for i in range(count)]
    return {
        "InputPathsMap": {k: f"$.detail.{k}" for k in keys},
        "InputTemplate": "{" + ", ".join(f'"{k}": "<{k}>"' for k in keys) + "}",
    }


def _gone(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _targets(events, rule: str, bus: str) -> list[dict]:
    found, token = [], None
    while True:
        kw = {"Rule": rule, "EventBusName": bus}
        if token:
            kw["NextToken"] = token
        page = events.list_targets_by_rule(**kw)
        found.extend(page["Targets"])
        token = page.get("NextToken")
        if not token:
            return found


def _first_message(sqs, url: str, budget_s: float = 120.0) -> dict:
    """The first message to arrive on ``url``, its body parsed; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10)
        for msg in got.get("Messages", []):
            return json.loads(msg["Body"])
    raise AssertionError(f"no message reached the queue within {budget_s}s")


@tags(
    "axis:rejection", "cap:c4", "cap:c7", "concern:data-plane", "concern:eventing",
    "concern:negative-classes", "dp:api", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """An input transformer takes at most 100 InputPathsMap entries: 101 is refused and adds no
    target, while 100 entries each render their own event field into the delivered message.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-transform-target-input.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-paths-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    queue = ctx.unique_name("sim2real-paths-q-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    rule = ctx.unique_name("sim2real-paths-rule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]}),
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

    over = [{"Id": "over", "Arn": queue_arn, "InputTransformer": _transformer(101)}]
    got = _refused(lambda: events.put_targets(Rule=rule, EventBusName=bus, Targets=over))
    # The message echoes the map; its entry order is not documented, so entries compare as a set.
    head = "1 validation error detected: Value '{"
    tail = ("}' at 'targets.1.member.inputTransformer.inputPathsMap' failed to satisfy "
            "constraint: Member must have length less than or equal to 100")
    msg = got[1]
    echoed = msg[len(head):-len(tail)].split(", ") if msg.startswith(head) and msg.endswith(tail) else []
    sent_paths = [f"{k}={v}" for k, v in over[0]["InputTransformer"]["InputPathsMap"].items()]
    assert sorted(echoed) == sorted(sent_paths), (
        f"the refusal must echo the 101 entries sent, got {len(echoed)} entries in {msg[:200]!r}"
    )
    expected = ("ValidationException", head + ", ".join(echoed) + tail)
    assert got == expected, f"101 InputPathsMap entries must be refused, expected {expected!r}, got {got!r}"
    left = _targets(events, rule, bus)
    assert left == [], f"the refused PutTargets must add no target, got {len(left)} target(s)"

    at_limit = [{"Id": "limit", "Arn": queue_arn, "InputTransformer": _transformer(100)}]
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=at_limit)
    ctx.on_cleanup(_gone(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["limit"]),
                         "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"100 entries must be accepted, got {put!r}"
    stored = _targets(events, rule, bus)
    assert [len(t["InputTransformer"]["InputPathsMap"]) for t in stored] == [100], (
        f"the rule must hold one target with 100 paths, got {[t.get('Id') for t in stored]!r}"
    )

    detail = {f"p{i:03d}": f"v{i}-{uuid.uuid4().hex[:8]}" for i in range(100)}
    sent = events.put_events(Entries=[{
        "EventBusName": bus, "Source": _SOURCE, "DetailType": _DETAIL_TYPE,
        "Detail": json.dumps(detail),
    }])
    assert sent["FailedEntryCount"] == 0, f"the event must be accepted, got {sent['Entries']!r}"

    body = _first_message(sqs, url)
    assert body == detail, (
        "each of the 100 placeholders must render its own field; mismatched keys: "
        f"{sorted(k for k in detail if body.get(k) != detail[k])[:10]!r}, body keys {len(body)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
