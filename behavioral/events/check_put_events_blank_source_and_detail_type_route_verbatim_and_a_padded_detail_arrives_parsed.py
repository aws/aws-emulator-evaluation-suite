"""put-events-blank-source-and-detail-type-route-verbatim-and-a-padded-detail-arrives-parsed."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-blank-source-and-detail-type-route-verbatim-and-a-padded-detail-arrives-parsed"
GROUP = "put-events"
SERVICES = ["events"]

_KEY = {"Key": "purpose", "Value": "put-events-blank-values"}
_ONE_SPACE = " "
_TWO_SPACES = "  "


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _events(sqs, url: str) -> list[dict]:
    """The events one short receive returns, each deleted from the queue once read."""
    page = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for msg in page.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        out.append(json.loads(msg["Body"]))
    return out


def _name(event: dict) -> str:
    detail = event.get("detail")
    return detail.get("name", "?") if isinstance(detail, dict) else "?"


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A whitespace-only Source and DetailType are kept verbatim: an exact-match rule on them routes
    only that spacing, and a Detail padded with spaces is delivered as the parsed JSON object.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name()[:64]
    bus_arn = events.create_event_bus(Name=bus, Tags=[_KEY])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=ctx.unique_name()[:80],
                           tags={_KEY["Key"]: _KEY["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule = ctx.unique_name()[:64]
    pattern = {"source": [_ONE_SPACE], "detail-type": [_TWO_SPACES]}
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, Tags=[_KEY],
                               EventPattern=json.dumps(pattern))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    wired = events.put_targets(Rule=rule, EventBusName=bus,
                               Targets=[{"Id": "blank", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus,
                                                           Ids=["blank"]),
                             "ResourceNotFoundException"))
    assert wired["FailedEntryCount"] == 0, f"PutTargets failed: {wired['FailedEntries']!r}"

    def entry(name: str, source: str, detail_type: str) -> dict:
        return {"EventBusName": bus_arn, "Source": source, "DetailType": detail_type,
                "Detail": "  " + json.dumps({"name": name, "n": 7}) + " \n"}

    # The new rule may not match at once; the exact entry is resent until one copy arrives.
    received: list[dict] = []
    warm_by = time.monotonic() + 120
    while not any(_name(e) == "exact" for e in received):
        assert time.monotonic() < warm_by, f"the exact entry never arrived in 120 s; saw {received!r}"
        began = time.monotonic()
        sent = events.put_events(Entries=[entry("exact", _ONE_SPACE, _TWO_SPACES)])
        assert sent["FailedEntryCount"] == 0, f"the exact entry failed: {sent['Entries']!r}"
        while not any(_name(e) == "exact" for e in received) and time.monotonic() - began < 15:
            received.extend(_events(sqs, url))
    latency = time.monotonic() - began

    first = next(e for e in received if _name(e) == "exact")
    assert (first["source"], first["detail-type"]) == (_ONE_SPACE, _TWO_SPACES), (
        f"delivered source/detail-type were {first['source']!r}/{first['detail-type']!r}"
    )
    assert first["detail"] == {"name": "exact", "n": 7}, (
        f"the padded Detail arrived as {first['detail']!r}, expected the parsed object"
    )

    near = events.put_events(Entries=[entry("wider-source", _TWO_SPACES, _TWO_SPACES),
                                      entry("narrower-type", _ONE_SPACE, _ONE_SPACE),
                                      entry("closing", _ONE_SPACE, _TWO_SPACES)])
    assert near["FailedEntryCount"] == 0, f"the spacing variants failed: {near['Entries']!r}"

    deadline = time.monotonic() + 120
    while not any(_name(e) == "closing" for e in received):
        assert time.monotonic() < deadline, (
            f"the closing exact entry never arrived; saw {[_name(e) for e in received]!r}"
        )
        received.extend(_events(sqs, url))
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        received.extend(_events(sqs, url))
    names = {_name(e) for e in received}
    assert names == {"exact", "closing"}, (
        f"the rule routed {sorted(names)!r}; only the exact spacing should match"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
