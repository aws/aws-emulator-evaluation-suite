"""events-null-pattern-on-a-nested-leaf-withholds-falsy-values-and-a-null-parent."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-null-pattern-on-a-nested-leaf-withholds-falsy-values-and-a-null-parent"
GROUP = "pattern-null"
SERVICES = ["events", "sqs"]

# The leaf under test is detail.order.coupon; only a JSON null there is a match.
MATCHER = {"order": {"coupon": [None]}}
CASES = {
    "null-leaf": {"order": {"coupon": None}},
    "false-leaf": {"order": {"coupon": False}},
    "zero-leaf": {"order": {"coupon": 0}},
    "null-parent": {"order": None},
    "leaf-absent": {"order": {"total": 1}},
}
DELIVERED = {"null-leaf"}
QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    """A tagged queue of this run; returns (url, arn) and registers its delete."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-xsvc-{label}-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _route(ctx, events, sqs, bus: str, pattern: dict, url: str, arn: str) -> None:
    """A rule on ``bus`` sending ``pattern`` matches to the queue, allowed by a policy on that rule."""
    name = ctx.unique_name("sim2real-xsvc-rule-")
    rule_arn = events.put_rule(
        Name=name, EventBusName=bus, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(
        lambda n=name: events.delete_rule(Name=n, EventBusName=bus), "ResourceNotFoundException"
    ))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    out = events.put_targets(Rule=name, EventBusName=bus, Targets=[{"Id": "q", "Arn": arn}])
    ctx.on_cleanup(_teardown(
        lambda n=name: events.remove_targets(Rule=n, EventBusName=bus, Ids=["q"]),
        "ResourceNotFoundException",
    ))
    assert out["FailedEntryCount"] == 0, f"PutTargets refused the queue: {out['FailedEntries']!r}"


def _drain(sqs, url: str) -> list[dict]:
    """One short receive; deletes what it read and returns the delivered event envelopes."""
    msgs = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1
    ).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A [null] matcher on a nested leaf delivers only the event whose leaf is JSON null; false,
    0, a null parent object and an absent leaf are withheld while a source-only twin rule gets all.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-event-patterns-null-values.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.xsvc.null.")
    detail_type = "Order Priced"

    probe_url, probe_arn = _queue(ctx, sqs, "probe")
    twin_url, twin_arn = _queue(ctx, sqs, "twin")

    bus = ctx.unique_name("sim2real-xsvc-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))

    _route(ctx, events, sqs, bus,
           {"source": [source], "detail-type": [detail_type], "detail": MATCHER},
           probe_url, probe_arn)
    _route(ctx, events, sqs, bus, {"source": [source]}, twin_url, twin_arn)

    entries = [
        {"EventBusName": bus, "Source": source, "DetailType": detail_type,
         "Detail": json.dumps({"case": case, **body})}
        for case, body in CASES.items()
    ]
    put = events.put_events(Entries=entries)
    assert put["FailedEntryCount"] == 0, f"PutEvents failed entries: {put['Entries']!r}"

    # The twin rule sees every case: its arrival is the barrier the withheld cases are held to.
    started = time.monotonic()
    twin_seen: set[str] = set()
    while twin_seen != set(CASES):
        twin_seen |= {e["detail"]["case"] for e in _drain(sqs, twin_url)}
        assert time.monotonic() - started < 120, (
            f"the source-only twin rule delivered only {sorted(twin_seen)!r} of {sorted(CASES)!r}"
        )
    latency = time.monotonic() - started

    probe: dict[str, dict] = {}
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline or not DELIVERED <= set(probe):
        for env in _drain(sqs, probe_url):
            probe[env["detail"]["case"]] = env
        assert time.monotonic() - started < 180, (
            f"the [null] rule delivered {sorted(probe)!r}, still missing {sorted(DELIVERED)!r}"
        )

    assert set(probe) == DELIVERED, (
        f"the [null] rule delivered {sorted(probe)!r}; only {sorted(DELIVERED)!r} has a null leaf"
    )
    delivered = probe["null-leaf"]
    assert (delivered["source"], delivered["detail-type"]) == (source, detail_type), (
        f"the delivered envelope names another source or detail-type: {delivered!r}"
    )
    assert delivered["detail"] == {"case": "null-leaf", **CASES["null-leaf"]}, (
        f"the delivered detail was altered: {delivered['detail']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
