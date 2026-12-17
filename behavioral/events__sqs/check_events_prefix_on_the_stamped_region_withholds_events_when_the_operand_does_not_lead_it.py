"""events-prefix-on-the-stamped-region-withholds-events-when-the-operand-does-not-lead-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-prefix-on-the-stamped-region-withholds-events-when-the-operand-does-not-lead-it"
GROUP = "event-pattern-delivery"
SERVICES = ["events", "sqs"]

_DETAIL_TYPE = "Region Probe"
# The put event's detail carries its own "region" key, which the envelope matcher must ignore.
_DETAIL_REGION = "zz-north-1"
_CONTROL_TYPE = "Region Probe Control"
_MISSING_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _guarded(action, *missing: str):
    """Teardown wrapper: re-raises every error except the resource's own not-found codes."""

    def act() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return act


def _fetch(sqs, url: str) -> list[dict]:
    """A single short receive; deletes and returns the envelopes in it."""
    page = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    envs = []
    for msg in page.get("Messages", []):
        envs.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return envs


def _wire(ctx, events, sqs, bus: str, pattern: dict) -> str:
    """A tagged queue fed by its own rule on ``bus``; returns the queue URL, all teardowns registered."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_guarded(lambda: sqs.delete_queue(QueueUrl=url), _MISSING_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-xsvc-rule-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_guarded(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                            "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "q", "Arn": arn}])
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    ctx.on_cleanup(_guarded(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["q"]),
                            "ResourceNotFoundException"))
    return url


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A prefix on the region EventBridge stamps on the envelope withholds the event when the operand
    sits inside the region, differs in case, runs past its end or fits only the detail's own "region",
    while each such rule delivers its control event and the region's true leading characters deliver it.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real-xsvc-src-")
    bus = ctx.unique_name("sim2real-xsvc-bus-")
    region = ctx.region

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    withheld_operands = {
        "inside": region[1:5],
        "upper-case": region[:3].upper(),
        "past-the-end": f"{region}.0",
        "detail-only": _DETAIL_REGION[:3],
    }
    # Each withholding rule also admits the control detail-type, so its own queue shows it is live.
    withheld = {
        label: _wire(ctx, events, sqs, bus, {"source": [source], "$or": [
            {"region": [{"prefix": operand}]}, {"detail-type": [_CONTROL_TYPE]}]})
        for label, operand in withheld_operands.items()
    }
    leading = _wire(ctx, events, sqs, bus, {"source": [source], "region": [{"prefix": region[:3]}]})

    probe = {"EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
             "Detail": json.dumps({"region": _DETAIL_REGION})}
    control = {"EventBusName": bus, "Source": source, "DetailType": _CONTROL_TYPE,
               "Detail": json.dumps({"region": _DETAIL_REGION})}
    queues = {**withheld, "leading": leading}
    got: dict[str, list[dict]] = {label: [] for label in queues}

    def ready() -> bool:
        """Every withholding queue holds a control event and the leading queue holds the probe."""
        return (all(any(e["detail-type"] == _CONTROL_TYPE for e in got[label]) for label in withheld)
                and any(e["detail-type"] == _DETAIL_TYPE for e in got["leading"]))

    sends = 0
    sent = 0.0
    cutoff = time.monotonic() + 180
    # Re-send (five times at most) while a newly created rule has not started matching.
    while not ready():
        if sends < 5 and (sends == 0 or time.monotonic() - sent > 30):
            put = events.put_events(Entries=[probe, control])
            assert put["FailedEntryCount"] == 0, f"PutEvents refused an entry: {put['Entries']!r}"
            sends += 1
            sent = time.monotonic()
        for label, url in queues.items():
            got[label].extend(_fetch(sqs, url))
        if time.monotonic() > cutoff:
            seen = {label: sorted({e["detail-type"] for e in envs}) for label, envs in got.items()}
            raise AssertionError(f"after {sends} sends the queues held only {seen!r}")
    latency = time.monotonic() - sent

    env = next(e for e in got["leading"] if e["detail-type"] == _DETAIL_TYPE)
    assert (env["region"], env["account"], env["source"]) == (region, ctx.account, source), (
        f"the delivered envelope carries region/source {env['region']!r}/{env['source']!r}"
    )
    assert env["detail"] == {"region": _DETAIL_REGION}, f"the detail changed in transit: {env['detail']!r}"

    # Every withholding rule is proven live; watch its queue for three times the latency more.
    stop = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < stop:
        for label, url in withheld.items():
            got[label].extend(_fetch(sqs, url))
    leaks = {label: sum(e["detail-type"] == _DETAIL_TYPE for e in got[label]) for label in withheld}
    assert all(n == 0 for n in leaks.values()), (
        f"prefix rules whose operand does not lead {region!r} delivered the probe: {leaks!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
