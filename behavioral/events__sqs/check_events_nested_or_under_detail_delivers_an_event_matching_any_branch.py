"""events-nested-or-under-detail-delivers-an-event-matching-any-branch."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-nested-or-under-detail-delivers-an-event-matching-any-branch"
GROUP = "pattern-or"
SERVICES = ["events", "sqs"]

# $or nested inside detail: a numeric range on one field, or a prefix on another.
MATCHER = {"$or": [{"count": [{"numeric": [">", 0, "<=", 5]}]}, {"zone": [{"prefix": "eu-"}]}]}
CASES = {
    "range-inside": {"count": 3},
    "range-upper-bound": {"count": 5},
    "prefix-branch": {"zone": "eu-central"},
    "both-branches": {"count": 1, "zone": "eu-north"},
    "neither-branch": {"count": 6, "zone": "us-east"},
    "range-lower-bound": {"count": 0},
    "count-as-text": {"count": "3"},
}
DELIVERED = {"range-inside", "range-upper-bound", "prefix-branch", "both-branches"}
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


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """An $or nested under detail delivers each event that satisfies any one branch, numeric or prefix,
    and withholds one satisfying none, a count on the excluded bound or a count sent as text.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.xsvc.or.")
    detail_type = "Stock Counted"

    probe_url, probe_arn = _queue(ctx, sqs, "probe")
    twin_url, twin_arn = _queue(ctx, sqs, "twin")

    bus = ctx.unique_name("sim2real-xsvc-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))

    _route(ctx, events, sqs, bus, {"source": [source], "detail-type": [detail_type], "detail": MATCHER}, probe_url, probe_arn)
    _route(ctx, events, sqs, bus, {"source": [source]}, twin_url, twin_arn)

    entries = [
        {"EventBusName": bus, "Source": source, "DetailType": detail_type,
         "Detail": json.dumps({"case": case, **body})}
        for case, body in CASES.items()
    ]
    put = events.put_events(Entries=entries)
    assert put["FailedEntryCount"] == 0, f"PutEvents failed entries: {put['Entries']!r}"

    # Every case reaches the source-only twin rule; that arrival bounds the wait on the probe.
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
            f"the nested $or rule delivered {sorted(probe)!r}, still missing {sorted(DELIVERED)!r}"
        )

    assert set(probe) == DELIVERED, (
        f"the nested $or rule delivered {sorted(probe)!r}; the set satisfying a branch is {sorted(DELIVERED)!r}"
    )
    for case in DELIVERED:
        assert probe[case]["detail"] == {"case": case, **CASES[case]}, (
            f"the delivered detail of {case!r} was altered: {probe[case]['detail']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
