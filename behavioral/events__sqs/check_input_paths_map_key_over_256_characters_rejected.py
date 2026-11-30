"""input-paths-map-key-over-256-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "input-paths-map-key-over-256-characters-rejected"
GROUP = "rejection"
SERVICES = ["events", "sqs"]

_KEY_MAX = 256
_SOURCE = "sim2real.pathkey"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _targets(events, rule: str, bus: str) -> list[dict]:
    found: list[dict] = []
    token = None
    while True:
        kwargs = {"Rule": rule, "EventBusName": bus}
        if token:
            kwargs["NextToken"] = token
        page = events.list_targets_by_rule(**kwargs)
        found.extend(page["Targets"])
        token = page.get("NextToken")
        if not token:
            return found


def _first_body(sqs, url: str, budget_s: float = 120.0) -> str:
    """The body of the first message to reach ``url``; delivery is asynchronous."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10).get(
            "Messages", []
        )
        if msgs:
            return msgs[0]["Body"]
    raise AssertionError(f"no event reached the queue within {budget_s:.0f}s")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An InputPathsMap key of 257 characters is refused and attaches nothing; a 256-character
    key is accepted and its placeholder is filled from the event delivered to the queue.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-pathkey-bus-")
    rule = ctx.unique_name("sim2real-pathkey-rule-")
    queue = ctx.unique_name("sim2real-pathkey-q-")
    marker = ctx.unique_name("m-")

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE]}),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    over_key = "k" * (_KEY_MAX + 1)
    got = _refusal(
        lambda: events.put_targets(
            Rule=rule,
            EventBusName=bus,
            Targets=[{
                "Id": "over",
                "Arn": queue_arn,
                "InputTransformer": {
                    "InputPathsMap": {over_key: "$.detail.marker"},
                    "InputTemplate": f'{{"m": <{over_key}>}}',
                },
            }],
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{{{over_key}=$.detail.marker}}' at "
        "'targets.1.member.inputTransformer.inputPathsMap' failed to satisfy constraint: "
        f"Map keys must satisfy constraint: [Member must have length less than or equal to "
        f"{_KEY_MAX}, Member must have length greater than or equal to 1, Member must satisfy "
        "regular expression pattern: [A-Za-z0-9\\_\\-]+]",
    )
    assert got == expected, f"a {len(over_key)}-character key gave {got!r}, expected {expected!r}"
    assert _targets(events, rule, bus) == [], "the refused PutTargets left a target on the rule"

    key = "k" * _KEY_MAX
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["at-limit"]),
            "ResourceNotFoundException",
        )
    )
    ok = events.put_targets(
        Rule=rule,
        EventBusName=bus,
        Targets=[{
            "Id": "at-limit",
            "Arn": queue_arn,
            "InputTransformer": {
                "InputPathsMap": {key: "$.detail.marker"},
                "InputTemplate": f'{{"m": <{key}>}}',
            },
        }],
    )
    assert ok["FailedEntryCount"] == 0, f"the 256-character key was refused: {ok['FailedEntries']!r}"
    stored = _targets(events, rule, bus)
    assert [t["InputTransformer"]["InputPathsMap"] for t in stored] == [{key: "$.detail.marker"}], (
        f"ListTargetsByRule holds {len(stored)} target(s); the stored map is not the one sent"
    )

    sent = events.put_events(Entries=[{
        "EventBusName": bus,
        "Source": _SOURCE,
        "DetailType": "path key",
        "Detail": json.dumps({"marker": marker}),
    }])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed an entry: {sent['Entries']!r}"

    body = json.loads(_first_body(sqs, url))
    assert body == {"m": marker}, f"the queue received {body!r}, expected the transformed {{'m': marker}}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
