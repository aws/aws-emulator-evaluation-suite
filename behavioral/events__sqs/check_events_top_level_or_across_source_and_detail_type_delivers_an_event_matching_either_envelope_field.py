"""events-top-level-or-across-source-and-detail-type-delivers-an-event-matching-either-envelope-field."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-top-level-or-across-source-and-detail-type-delivers-an-event-matching-either-envelope-field"
GROUP = "event-pattern-delivery"
SERVICES = ["events", "sqs"]

_WANTED_TYPE = "Payment Settled"
_OTHER_TYPE = "Payment Queued"
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _cleanup(fn, *absent: str):
    """Run ``fn`` at teardown; return quietly only when AWS answers one of the ``absent`` codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _take(sqs, url: str) -> list[dict]:
    """Receive once (short wait), delete what came, and return the envelopes."""
    reply = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    envs = []
    for msg in reply.get("Messages", []):
        envs.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return envs


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A top-level $or whose branches name the envelope source and the detail-type delivers an event
    matching either branch or both; one matching neither, or naming both only inside its detail, is not.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    wanted_src = ctx.unique_name("sim2real-xsvc-pay-")
    other_src = ctx.unique_name("sim2real-xsvc-ledger-")
    bus = ctx.unique_name("sim2real-xsvc-bus-")
    rule = ctx.unique_name("sim2real-xsvc-rule-")
    cases = {
        "source-branch": (wanted_src, _OTHER_TYPE, {}, True),
        "detail-type-branch": (other_src, _WANTED_TYPE, {}, True),
        "both-branches": (wanted_src, _WANTED_TYPE, {}, True),
        "neither-branch": (other_src, _OTHER_TYPE, {}, False),
        "both-only-in-detail": (other_src, _OTHER_TYPE,
                                {"source": wanted_src, "detail-type": _WANTED_TYPE}, False),
        "detail-type-lower-case": (other_src, _WANTED_TYPE.lower(), {}, False),
    }
    expected = {k for k, v in cases.items() if v[3]}

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_cleanup(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_cleanup(lambda: sqs.delete_queue(QueueUrl=url), _NO_QUEUE))
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    pattern = {"$or": [{"source": [wanted_src]}, {"detail-type": [_WANTED_TYPE]}]}
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_cleanup(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                            "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": q_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    out = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "pay", "Arn": q_arn}])
    assert out["FailedEntryCount"] == 0, f"PutTargets failed: {out['FailedEntries']!r}"
    ctx.on_cleanup(_cleanup(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["pay"]),
                            "ResourceNotFoundException"))

    batch = [{"EventBusName": bus, "Source": src, "DetailType": dt,
              "Detail": json.dumps({"label": label, **extra})}
             for label, (src, dt, extra, _) in cases.items()]
    landed: dict[str, dict] = {}
    tries = 0
    last = 0.0
    end = time.monotonic() + 180
    # The new rule may not match the first events it is sent, so the batch goes again (five at most).
    while not expected <= set(landed):
        if tries < 5 and (tries == 0 or time.monotonic() - last > 30):
            res = events.put_events(Entries=batch)
            assert res["FailedEntryCount"] == 0, f"PutEvents refused entries: {res['Entries']!r}"
            tries += 1
            last = time.monotonic()
        for env in _take(sqs, url):
            landed[env["detail"]["label"]] = env
        if time.monotonic() > end:
            raise AssertionError(f"delivered only {sorted(landed)!r}; expected {sorted(expected)!r}")
    latency = time.monotonic() - last

    # Keep draining for three times the latency the delivered events took, to catch a late leak.
    finish = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < finish:
        for env in _take(sqs, url):
            landed[env["detail"]["label"]] = env

    assert set(landed) == expected, (
        f"the envelope $or delivered {sorted(landed)!r}; expected {sorted(expected)!r}"
    )
    for label in sorted(expected):
        src, dt, _, _ = cases[label]
        env = landed[label]
        assert (env["source"], env["detail-type"]) == (src, dt), (
            f"{label}: delivered as {env['source']!r}/{env['detail-type']!r}, put as {src!r}/{dt!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
