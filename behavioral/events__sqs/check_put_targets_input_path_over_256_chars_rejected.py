"""put-targets-input-path-over-256-chars-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-input-path-over-256-chars-rejected"
GROUP = "input-path-bounds"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.inputpath.bounds"
_DETAIL_TYPE = "PathLengthProbe"
_PREFIX = "$.detail."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _target_ids(events, rule: str, bus: str) -> dict[str, dict]:
    found: dict[str, dict] = {}
    kwargs = {"Rule": rule, "EventBusName": bus}
    while True:
        page = events.list_targets_by_rule(**kwargs)
        for target in page["Targets"]:
            found[target["Id"]] = target
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _await_message(sqs, url: str, attempts: int = 12) -> list[dict]:
    """Long-poll the queue until a message arrives; raise when none does."""
    for _ in range(attempts):
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        if got.get("Messages"):
            return got["Messages"]
    raise AssertionError(f"no event reached the queue in {attempts} long polls of 10 s")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A target InputPath of 257 characters is refused and leaves no target, while a 256-character
    path is stored verbatim and extracts exactly the addressed detail field into the delivered body.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-ipbus-")
    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    queue = ctx.unique_name("sim2real-ipq-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule = ctx.unique_name("sim2real-iprule-")
    pattern = {"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]}
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                               State="ENABLED", Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RuleDelivers",
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    field = ("selectedfield" * 20)[: 256 - len(_PREFIX)]
    at_limit = _PREFIX + field
    over_limit = at_limit + "x"
    assert len(at_limit) == 256 and len(over_limit) == 257, (
        f"path lengths were {len(at_limit)} and {len(over_limit)}, expected 256 and 257"
    )

    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["over-limit"]),
        "ResourceNotFoundException"))
    got = _refusal(lambda: events.put_targets(
        Rule=rule, EventBusName=bus,
        Targets=[{"Id": "over-limit", "Arn": queue_arn, "InputPath": over_limit}]))
    want = ("ValidationException",
            f"1 validation error detected: Value '{over_limit}' at 'targets.1.member.inputPath' "
            "failed to satisfy constraint: Member must have length less than or equal to 256")
    assert got == want, f"a 257-character InputPath answered {got!r}, expected {want!r}"

    put = events.put_targets(
        Rule=rule, EventBusName=bus,
        Targets=[{"Id": "at-limit", "Arn": queue_arn, "InputPath": at_limit}])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["at-limit"]),
        "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"a 256-character InputPath was refused: {put!r}"

    targets = _target_ids(events, rule, bus)
    assert sorted(targets) == ["at-limit"], (
        f"the rule holds targets {sorted(targets)!r}; only the 256-character one was accepted"
    )
    stored = targets["at-limit"].get("InputPath")
    assert stored == at_limit, f"the stored InputPath was {stored!r}, expected the path sent"

    marker = ctx.unique_name("order-")
    selected = {"order": marker, "quantity": 3, "lines": ["a", "b"]}
    detail = {field: selected, "ignored": {"order": "not-this-one"}}
    sent = events.put_events(Entries=[{
        "EventBusName": bus, "Source": _SOURCE, "DetailType": _DETAIL_TYPE,
        "Detail": json.dumps(detail),
    }])
    assert sent["FailedEntryCount"] == 0, f"PutEvents reported a failed entry: {sent['Entries']!r}"

    messages = _await_message(sqs, url)
    bodies = [json.loads(m["Body"]) for m in messages]
    # Delivery is at least once, so a duplicate is legal; every body must be the selected field.
    assert bodies and all(b == selected for b in bodies), (
        f"the queue received {bodies!r}; the 256-character path selects only {selected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
