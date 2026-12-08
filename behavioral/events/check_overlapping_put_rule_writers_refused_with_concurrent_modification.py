"""overlapping-put-rule-writers-refused-with-concurrent-modification."""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "overlapping-put-rule-writers-refused-with-concurrent-modification"
GROUP = "concurrency"
SERVICES = ["events"]

_WRITERS = 10
_RULE_ARN = re.compile(r"^arn:aws[a-z-]*:events:[a-z0-9-]+:\d{12}:rule/(?P<bus>[^/]+)/(?P<rule>[^/]+)$")


def _gone_ok(fn) -> None:
    """Run a delete; only the resource's own not-found code counts as already deleted."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _attempt(fn):
    """Return (None, None, None) on success, else (code, message, status) of the refusal."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    return None, None, None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutRule calls that overlap on one rule either succeed or are refused with
    ConcurrentModificationException (HTTP 400) naming the rule and its bus; at least one writer
    wins, the stored rule carries a winner's description, and a later solo PutRule still applies."""
    events = ctx.client("events")
    bus = ctx.unique_name("sim2real-race-bus-")
    rule = ctx.unique_name("sim2real-race-rule-")
    pattern = json.dumps({"source": ["orders.intake"], "detail-type": ["OrderReceived"]})

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _gone_ok(lambda: events.delete_event_bus(Name=bus)))

    created = events.put_rule(
        Name=rule, EventBusName=bus, EventPattern=pattern, Description="before-race"
    )
    ctx.on_cleanup(lambda: _gone_ok(lambda: events.delete_rule(Name=rule, EventBusName=bus)))
    shape = _RULE_ARN.match(created["RuleArn"])
    assert shape and shape["bus"] == bus and shape["rule"] == rule, (
        f"PutRule returned a RuleArn not shaped arn:...:rule/<bus>/<rule> for this bus and rule "
        f"(length {len(created['RuleArn'])})"
    )

    descriptions = [f"writer-{i}" for i in range(_WRITERS)]
    with ThreadPoolExecutor(max_workers=_WRITERS) as pool:
        futures = [
            pool.submit(
                _attempt,
                lambda d=d: events.put_rule(
                    Name=rule, EventBusName=bus, EventPattern=pattern, Description=d
                ),
            )
            for d in descriptions
        ]
        outcomes = [f.result() for f in futures]

    expected_message = f"Rule {rule} on EventBus {bus} was modified concurrently."
    winners = set()
    for desc, (code, message, status) in zip(descriptions, outcomes):
        if code is None:
            winners.add(desc)
            continue
        assert code == "ConcurrentModificationException", (
            f"an overlapping PutRule was refused with {code!r}, expected "
            "ConcurrentModificationException or success"
        )
        assert status == 400, f"ConcurrentModificationException came with HTTP {status}, expected 400"
        assert message == expected_message, (
            "ConcurrentModificationException message differs from "
            f"'Rule <rule> on EventBus <bus> was modified concurrently.': {message!r}"
        )
    assert winners, f"none of the {_WRITERS} overlapping PutRule calls succeeded"

    stored = events.describe_rule(Name=rule, EventBusName=bus)
    assert stored["Description"] in winners, (
        f"after the race DescribeRule shows description {stored.get('Description')!r}, "
        f"which no successful writer sent (winners: {sorted(winners)})"
    )
    assert json.loads(stored["EventPattern"]) == json.loads(pattern), (
        f"after the race the rule's pattern is {stored.get('EventPattern')!r}, expected {pattern!r}"
    )
    assert stored["State"] == "ENABLED", f"after the race the rule is {stored.get('State')!r}"

    events.put_rule(Name=rule, EventBusName=bus, EventPattern=pattern, Description="after-race")
    settled = events.describe_rule(Name=rule, EventBusName=bus)
    assert settled["Description"] == "after-race", (
        f"a solo PutRule after the race left description {settled.get('Description')!r}, "
        "expected 'after-race'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
