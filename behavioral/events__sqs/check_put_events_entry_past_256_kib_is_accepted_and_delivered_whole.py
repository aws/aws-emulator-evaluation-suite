"""put-events-entry-past-256-kib-is-accepted-and-delivered-whole."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "put-events-entry-past-256-kib-is-accepted-and-delivered-whole"
GROUP = "put-events-size"
SERVICES = ["events", "sqs"]

_KIB_256 = 262144
_MIB = 1048576
_ROUTE_WAIT_S = 120.0
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _entry_of(bus: str, source: str, kind: str, weight: int, mark: str) -> dict:
    """An entry whose Source, DetailType and Detail weigh ``weight`` UTF-8 bytes together."""
    empty = json.dumps({"mark": mark, "fill": ""}, separators=(",", ":"))
    fill = weight - len(source) - len(kind) - len(empty)
    detail = json.dumps({"mark": mark, "fill": "k" * fill}, separators=(",", ":"))
    return {"EventBusName": bus, "Source": source, "DetailType": kind, "Detail": detail}


def _pull(sqs, url: str) -> list[dict]:
    """One receive; every message returned is deleted and its body parsed."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutEvents accepts an entry of exactly 256 KiB and one a byte larger, and a rule delivers
    each to its target with the Detail intact: 256 KiB is no limit on an entry.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-behav-kibbus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: events.delete_event_bus(Name=bus))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-kibq-"),
                           Attributes={"MaximumMessageSize": str(_MIB)},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    source = ctx.unique_name("sim2real.kib.")
    rule = ctx.unique_name("sim2real-behav-kibrule-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, State="ENABLED",
                               EventPattern=json.dumps({"source": [source]}))["RuleArn"]
    ctx.on_cleanup(lambda: events.delete_rule(Name=rule, EventBusName=bus))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "kib-q", "Arn": queue_arn}])
    ctx.on_cleanup(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["kib-q"]))
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"

    # A rule just created can miss its first events; send a small one until it arrives.
    warm = ctx.unique_name("warm-")
    deadline = time.monotonic() + _ROUTE_WAIT_S
    inbox: list[dict] = []
    while not any(b["detail"].get("mark") == warm for b in inbox):
        assert time.monotonic() < deadline, f"the rule routed nothing within {_ROUTE_WAIT_S}s"
        events.put_events(Entries=[{"EventBusName": bus, "Source": source, "DetailType": "warm",
                                    "Detail": json.dumps({"mark": warm})}])
        window = time.monotonic() + 10.0
        while time.monotonic() < window and not any(b["detail"].get("mark") == warm for b in inbox):
            inbox.extend(_pull(sqs, url))

    sent: dict[str, dict] = {}
    ids: dict[str, str] = {}
    for label, weight in (("at", _KIB_256), ("past", _KIB_256 + 1)):
        entry = _entry_of(bus, source, label, weight, ctx.unique_name(f"{label}-"))
        size = sum(len(entry[k].encode("utf-8")) for k in ("Source", "DetailType", "Detail"))
        assert size == weight, f"the {label} entry weighs {size} bytes, intended {weight}"
        answer = events.put_events(Entries=[entry])
        event_id = str(answer["Entries"][0].get("EventId"))
        assert answer["FailedEntryCount"] == 0 and _UUID.fullmatch(event_id), (
            f"an entry of {weight} bytes must be accepted with a UUID EventId, got {answer['Entries']!r}"
        )
        sent[label] = json.loads(entry["Detail"])
        ids[label] = event_id

    deadline = time.monotonic() + _ROUTE_WAIT_S
    arrived: dict[str, dict] = {}
    while set(arrived) != set(ids):
        assert time.monotonic() < deadline, (
            f"only {sorted(arrived)} of the accepted entries reached the queue within {_ROUTE_WAIT_S}s"
        )
        for body in _pull(sqs, url):
            if body["id"] in ids.values():
                arrived[body["detail-type"]] = body
    for label in ("at", "past"):
        body = arrived[label]
        assert (body["id"], body["source"]) == (ids[label], source), (
            f"the {label} event arrived as id {body['id']!r} from {body['source']!r}"
        )
        assert body["detail"] == sent[label], (
            f"the {label} event's Detail was altered in delivery: sent {len(sent[label]['fill'])} "
            f"fill bytes, received {len(body['detail'].get('fill', ''))}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
