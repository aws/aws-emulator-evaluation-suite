"""put-events-detail-type-limit-counts-characters-not-utf8-bytes-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "put-events-detail-type-limit-counts-characters-not-utf8-bytes-rejected"
GROUP = "put-events-detail-type"
SERVICES = ["events", "sqs"]

_MAX_CHARS = 128
_TOO_LONG = (
    "InvalidArgument",
    f"Parameter DetailType is not valid. Reason: DetailType can't have more than {_MAX_CHARS} characters.",
)
_ROUTE_WAIT_S = 120.0
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _drain_once(sqs, url: str) -> list[dict]:
    """One receive; every message returned is deleted and its body parsed."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutEvents limits DetailType to 128 characters, not bytes: 128 two-byte characters are accepted
    and delivered intact, while 129 fail that entry alone and never reach the rule's target.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-behav-dtbus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: events.delete_event_bus(Name=bus))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-dtq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    source = ctx.unique_name("sim2real.detailtype.")
    rule = ctx.unique_name("sim2real-behav-dtrule-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, State="ENABLED",
                               EventPattern=json.dumps({"source": [source]}))["RuleArn"]
    ctx.on_cleanup(lambda: events.delete_rule(Name=rule, EventBusName=bus))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "dt-q", "Arn": queue_arn}])
    ctx.on_cleanup(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["dt-q"]))
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"

    # Wait until the rule routes, so a missing delivery below is not a cold start.
    warm = ctx.unique_name("warm-")
    deadline = time.monotonic() + _ROUTE_WAIT_S
    seen: list[dict] = []
    while not any(b["detail"].get("mark") == warm for b in seen):
        assert time.monotonic() < deadline, f"the rule routed nothing within {_ROUTE_WAIT_S}s"
        events.put_events(Entries=[{"EventBusName": bus, "Source": source, "DetailType": "warm",
                                    "Detail": json.dumps({"mark": warm})}])
        window = time.monotonic() + 10.0
        while time.monotonic() < window and not any(b["detail"].get("mark") == warm for b in seen):
            seen.extend(_drain_once(sqs, url))

    at_limit = "é" * _MAX_CHARS
    over_limit = "é" * (_MAX_CHARS + 1)
    assert len(at_limit.encode("utf-8")) == 2 * _MAX_CHARS, "the at-limit DetailType must exceed 128 bytes"
    marks = {"at": ctx.unique_name("at-"), "over": ctx.unique_name("over-")}
    sent = time.monotonic()
    answer = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": at_limit,
         "Detail": json.dumps({"mark": marks["at"]})},
        {"EventBusName": bus, "Source": source, "DetailType": over_limit,
         "Detail": json.dumps({"mark": marks["over"]})},
    ])
    results = answer["Entries"]
    assert answer["FailedEntryCount"] == 1 and len(results) == 2, (
        f"exactly the 129-character entry must fail, got FailedEntryCount "
        f"{answer['FailedEntryCount']!r} and results {results!r}"
    )
    assert _UUID.fullmatch(str(results[0].get("EventId"))) and "ErrorCode" not in results[0], (
        f"a DetailType of {_MAX_CHARS} two-byte characters must be accepted with a UUID EventId, "
        f"got {results[0]!r}"
    )
    got = (results[1].get("ErrorCode"), results[1].get("ErrorMessage"))
    assert got == _TOO_LONG and "EventId" not in results[1], (
        f"a DetailType of {_MAX_CHARS + 1} characters must fail with {_TOO_LONG!r}, got {results[1]!r}"
    )

    delivered: list[dict] = []
    while not any(b["detail"].get("mark") == marks["at"] for b in delivered):
        assert time.monotonic() - sent < _ROUTE_WAIT_S, (
            f"the accepted entry never reached the queue; saw {len(delivered)} message(s)"
        )
        delivered.extend(_drain_once(sqs, url))
    latency = time.monotonic() - sent
    at_event = next(b for b in delivered if b["detail"].get("mark") == marks["at"])
    assert (at_event["detail-type"], at_event["id"]) == (at_limit, results[0]["EventId"]), (
        f"the accepted event arrived with detail-type of {len(at_event['detail-type'])} characters "
        f"and id {at_event['id']!r}; expected its {_MAX_CHARS} characters and the returned EventId"
    )

    hold_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_end:
        delivered.extend(_drain_once(sqs, url))
    refused = [b for b in delivered if b["detail"].get("mark") == marks["over"]]
    assert refused == [], f"{len(refused)} copy(ies) of the failed 129-character entry were delivered"
    # A second observable: the queue holds nothing the receives above did not take.
    depth = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert (depth["ApproximateNumberOfMessages"], depth["ApproximateNumberOfMessagesNotVisible"]) == ("0", "0"), (
        f"the queue still holds messages after every delivery was taken: {depth!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
