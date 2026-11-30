"""put-events-size-limit-counts-utf8-bytes-so-one-more-accented-char-is-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-size-limit-counts-utf8-bytes-so-one-more-accented-char-is-rejected"
GROUP = "put-events-size"
SERVICES = ["events", "sqs"]

_MIB = 1048576  # the entries of one PutEvents request may weigh this many bytes in all
_WIDE = "é"  # two bytes in UTF-8, one character
_WIDE_COUNT = 4000
_SMALL_WIDE = 16  # accented characters in the refused request's small routed entry
_SMALL_WEIGHT = 4096
_REFUSAL = ("ValidationException", "Total size of the entries in the request is over the limit.")
_ROUTE_WAIT_S = 120.0
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; raises if the call is accepted."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


def _weigh(entry: dict) -> int:
    """The documented entry size: UTF-8 bytes of Source, DetailType and Detail."""
    return sum(len(entry[k].encode("utf-8")) for k in ("Source", "DetailType", "Detail"))


def _entry(bus: str, source: str, tag: str, wide: int, weight: int) -> dict:
    """An entry whose Detail carries ``wide`` accented characters and is padded with ASCII so the
    entry weighs ``weight`` UTF-8 bytes; it then holds ``weight - wide`` characters."""
    kind = "sized"
    frame = json.dumps({"tag": tag, "wide": "", "pad": ""}, separators=(",", ":"))
    ascii_pad = weight - len(source) - len(kind) - len(frame) - 2 * wide
    detail = json.dumps(
        {"tag": tag, "wide": _WIDE * wide, "pad": "q" * ascii_pad},
        separators=(",", ":"), ensure_ascii=False,
    )
    return {"EventBusName": bus, "Source": source, "DetailType": kind, "Detail": detail}


def _take(sqs, url: str) -> list[dict]:
    """One receive from ``url``; every message returned is deleted and its body parsed."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutEvents weighs its entries in UTF-8 bytes, not characters: an entry of exactly 1 MiB with
    accented characters is accepted, and a request of as many characters but one byte heavier is
    refused whole, so its small routed entry never reaches the rule's queue.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-behav-utf8bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: events.delete_event_bus(Name=bus))

    queue = ctx.unique_name("sim2real-behav-utf8q-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # Only the routed source reaches the queue. The heavy entries use a source no rule matches,
    # since their envelopes would exceed what a queue message can hold; the refused request also
    # carries a small routed entry, whose delivery the queue would show.
    routed = ctx.unique_name("sim2real.utf8.in.")
    unrouted = ctx.unique_name("sim2real.utf8.no.")
    rule = ctx.unique_name("sim2real-behav-utf8rule-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, State="ENABLED",
                               EventPattern=json.dumps({"source": [routed]}))["RuleArn"]
    ctx.on_cleanup(lambda: events.delete_rule(Name=rule, EventBusName=bus))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "utf8-q", "Arn": queue_arn}])
    ctx.on_cleanup(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["utf8-q"]))
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"

    at_limit = _entry(bus, unrouted, "at", _WIDE_COUNT, _MIB)
    small = _entry(bus, routed, "over", _SMALL_WIDE, _SMALL_WEIGHT)
    heavy = _entry(bus, unrouted, "heavy", _WIDE_COUNT + 1 - _SMALL_WIDE, _MIB + 1 - _SMALL_WEIGHT)
    over = [small, heavy]
    over_weight = _weigh(small) + _weigh(heavy)
    assert (_weigh(at_limit), over_weight) == (_MIB, _MIB + 1), (
        f"the entries weigh {_weigh(at_limit)} and {over_weight} bytes, intended {_MIB} and {_MIB + 1}"
    )
    at_chars = sum(len(at_limit[k]) for k in ("Source", "DetailType", "Detail"))
    over_chars = sum(len(e[k]) for e in over for k in ("Source", "DetailType", "Detail"))
    assert at_chars == over_chars < _MIB, (
        f"the two requests hold {at_chars} and {over_chars} characters; intended equal, below {_MIB}"
    )

    accepted = events.put_events(Entries=[at_limit])
    accepted_id = str(accepted["Entries"][0].get("EventId"))
    assert accepted.get("FailedEntryCount") == 0 and _UUID.fullmatch(accepted_id), (
        f"an entry of exactly {_MIB} UTF-8 bytes must be accepted with a UUID EventId, "
        f"got {accepted['Entries']!r}"
    )

    got = _refusal(lambda: events.put_events(Entries=over))
    assert got == _REFUSAL, (
        f"a request of {_MIB + 1} UTF-8 bytes ({over_chars} characters) must be refused with "
        f"{_REFUSAL!r}, got {got!r}"
    )

    # The routed source delivers a small accented event: the wiring the refused small entry would use.
    probe = {"tag": ctx.unique_name("probe-"), "wide": _WIDE * 16}
    start = time.monotonic()
    deadline = start + _ROUTE_WAIT_S
    arrived: list[dict] = []
    while not any(b.get("detail") == probe for b in arrived):
        assert time.monotonic() < deadline, (
            f"no event on the routed source reached the queue within {_ROUTE_WAIT_S}s; "
            f"saw {len(arrived)} other message(s)"
        )
        events.put_events(Entries=[{"EventBusName": bus, "Source": routed, "DetailType": "probe",
                                    "Detail": json.dumps(probe, ensure_ascii=False)}])
        pass_end = time.monotonic() + 10.0
        while time.monotonic() < pass_end and not any(b.get("detail") == probe for b in arrived):
            arrived.extend(_take(sqs, url))
    latency = time.monotonic() - start

    # Every message seen, before the probe arrived and through the hold, is graded for the refused entry.
    hold_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_end:
        arrived.extend(_take(sqs, url))
    leaked = [b for b in arrived if b.get("detail", {}).get("tag") == "over"]
    assert leaked == [], f"{len(leaked)} copy(ies) of the refused request's routed entry reached the queue"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
