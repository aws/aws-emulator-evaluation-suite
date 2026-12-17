"""events-or-branch-null-matcher-withholds-events-whose-leaf-is-absent-or-not-null."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-or-branch-null-matcher-withholds-events-whose-leaf-is-absent-or-not-null"
GROUP = "event-pattern-delivery"
SERVICES = ["events", "sqs"]

_DETAIL_TYPE = "Cart Checked Out"
# One $or branch asks for a null coupon, the other for the gold tier.
_OR = [{"detail": {"coupon": [None]}}, {"detail": {"tier": ["gold"]}}]
_DETAILS = {
    "coupon-null": {"coupon": None, "tier": "silver"},
    "tier-gold": {"tier": "gold"},
    "coupon-absent": {"tier": "silver"},
    "coupon-string-null": {"coupon": "null", "tier": "silver"},
    "coupon-empty-object": {"coupon": {}, "tier": "silver"},
    "coupon-false": {"coupon": False, "tier": "silver"},
    "coupon-empty-string": {"coupon": "", "tier": "silver"},
}
_DELIVERED = {"coupon-null", "tier-gold"}
_QUEUE_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _swallow_gone(call, *gone: str):
    """Teardown running ``call``; only the named not-found codes mean the resource is gone."""

    def teardown() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return teardown


def _pull(sqs, url: str) -> list[dict]:
    """Read and delete up to ten messages in one short poll, returning their event bodies."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    bodies = []
    for m in resp.get("Messages", []):
        bodies.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A null matcher inside one $or branch withholds events whose leaf is absent, "null", {}, false or ""
    when no other branch matches, while the null leaf and the other branch each still deliver.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real-xsvc-src-")
    bus = ctx.unique_name("sim2real-xsvc-bus-")
    rule = ctx.unique_name("sim2real-xsvc-rule-")

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_swallow_gone(lambda: events.delete_event_bus(Name=bus),
                                 "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_swallow_gone(lambda: sqs.delete_queue(QueueUrl=url), _QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    pattern = {"source": [source], "detail-type": [_DETAIL_TYPE], "$or": _OR}
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_swallow_gone(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                                 "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "cart", "Arn": arn}])
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    ctx.on_cleanup(_swallow_gone(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["cart"]),
        "ResourceNotFoundException"))

    batch = [{"EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
              "Detail": json.dumps({"label": label, **body})} for label, body in _DETAILS.items()]
    arrived: dict[str, dict] = {}
    rounds = 0
    sent_at = 0.0
    give_up = time.monotonic() + 180
    # Re-send the whole batch, at most five times, while the new rule is not yet matching.
    while not _DELIVERED <= set(arrived):
        if rounds < 5 and (rounds == 0 or time.monotonic() - sent_at > 30):
            res = events.put_events(Entries=batch)
            assert res["FailedEntryCount"] == 0, f"PutEvents refused entries: {res['Entries']!r}"
            rounds += 1
            sent_at = time.monotonic()
        for body in _pull(sqs, url):
            arrived[body["detail"]["label"]] = body
        if time.monotonic() > give_up:
            raise AssertionError(f"the delivering events never all arrived: got {sorted(arrived)!r}")
    latency = time.monotonic() - sent_at

    # Keep reading for three times the delivery latency the controls showed, so a late event the
    # pattern should withhold still shows up here.
    stop = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < stop:
        for body in _pull(sqs, url):
            arrived[body["detail"]["label"]] = body

    leaked = sorted(set(arrived) - _DELIVERED)
    assert leaked == [], f"events matching neither $or branch were delivered: {leaked!r}"
    assert set(arrived) == _DELIVERED, f"delivered {sorted(arrived)!r}, expected {sorted(_DELIVERED)!r}"
    assert arrived["coupon-null"]["detail"] == {"label": "coupon-null", **_DETAILS["coupon-null"]}, (
        f"the null coupon was not delivered intact: {arrived['coupon-null']['detail']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
