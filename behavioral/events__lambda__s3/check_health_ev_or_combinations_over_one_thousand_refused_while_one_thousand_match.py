"""health-ev-or-combinations-over-one-thousand-refused-while-one-thousand-match."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-or-combinations-over-one-thousand-refused-while-one-thousand-match"
GROUP = "event-pattern-validation-rejection"
SERVICES = ["events"]

#: Documentation placeholder account for the envelope; TestEventPattern does not tie it to the caller.
_PLACEHOLDER_ACCOUNT = "123456789012"


def _health_envelope(region: str, **detail_overrides) -> dict:
    """One `AWS Health Event` envelope in the shape the AWS Health user guide documents."""
    detail = {
        "eventArn": f"arn:aws:health:{region}::event/EC2/AWS_EC2_OPERATIONAL_ISSUE/EXAMPLE1",
        "service": "EC2",
        "eventTypeCode": "AWS_EC2_OPERATIONAL_ISSUE",
        "eventTypeCategory": "issue",
        "eventScopeCode": "ACCOUNT_SPECIFIC",
        "startTime": "Wed, 10 Sep 2025 10:00:00 GMT",
        "statusCode": "open",
        "eventDescription": [{"language": "en_US", "latestDescription": "operational issue"}],
        "affectedEntities": [],
    }
    detail.update(detail_overrides)
    return {
        "version": "0",
        "id": "7bf73129-1428-4cd3-a780-95db273d1602",
        "detail-type": "AWS Health Event",
        "source": "aws.health",
        "account": _PLACEHOLDER_ACCOUNT,
        "time": "2025-09-10T10:00:00Z",
        "region": region,
        "resources": [],
        "detail": detail,
    }


def _matches(ev, pattern, event: dict) -> bool:
    """EventBridge's own verdict for ``event`` against ``pattern`` (a dict or raw JSON text)."""
    text = pattern if isinstance(pattern, str) else json.dumps(pattern)
    result = ev.test_event_pattern(EventPattern=text, Event=json.dumps(event))["Result"]
    assert isinstance(result, bool), f"TestEventPattern.Result must be a boolean, got {result!r}"
    return result


def _or_pattern(detail_types: int, services: int) -> dict:
    """A Health pattern with two `$or` arrays: ``detail_types * services`` rule combinations."""
    return {
        "source": ["aws.health"],
        "$or": [{"detail-type": [f"T{i:02d}"]} for i in range(detail_types)],
        "detail": {"$or": [{"service": [f"S{j:02d}"]} for j in range(services)]},
    }


def _error(call) -> tuple:
    """The (code, message) ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded where AWS refuses it: {result!r}")


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two `$or` arrays multiplying to exactly 1000 rule combinations are accepted and match, while
    one more branch (1025 combinations) is refused with InvalidEventPatternException.
    """
    ev = ctx.client("events")
    at_limit = _or_pattern(40, 25)
    over = _or_pattern(41, 25)
    assert len(json.dumps(over)) < 2048, "the over-limit pattern must stay inside the size limit"

    hit = dict(_health_envelope(ctx.region, service="S24"), **{"detail-type": "T39"})
    miss = dict(_health_envelope(ctx.region, service="S25"), **{"detail-type": "T39"})
    assert (_matches(ev, at_limit, hit), _matches(ev, at_limit, miss)) == (True, False), (
        "the 1000-combination pattern must be accepted, match its last branches and miss others"
    )

    got = _error(lambda: ev.test_event_pattern(EventPattern=json.dumps(over),
                                               Event=json.dumps(hit)))
    assert got == ("InvalidEventPatternException",
                   "Event pattern is not valid. Reason: Or operator is producing over 1000 rule "
                   "combinations"), (
        f"a pattern with 1025 $or combinations returned {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
