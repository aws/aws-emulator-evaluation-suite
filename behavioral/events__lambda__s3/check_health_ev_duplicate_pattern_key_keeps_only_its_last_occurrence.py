"""health-ev-duplicate-pattern-key-keeps-only-its-last-occurrence."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-duplicate-pattern-key-keeps-only-its-last-occurrence"
GROUP = "event-pattern-duplicate-keys"
SERVICES = ["events"]

#: Documentation placeholder account for the envelope; TestEventPattern does not tie it to the caller.
_PLACEHOLDER_ACCOUNT = "123456789012"


def _health_envelope(**detail_overrides) -> dict:
    """One `AWS Health Event` envelope in the shape the AWS Health user guide documents."""
    detail = {
        "eventArn": "arn:aws:health:us-east-1::event/EC2/AWS_EC2_OPERATIONAL_ISSUE/EXAMPLE1",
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
        "region": "us-east-1",  # the Health event's own documented region, not the target's
        "resources": [],
        "detail": detail,
    }


def _matches(ev, pattern, event: dict) -> bool:
    """EventBridge's own verdict for ``event`` against ``pattern`` (a dict or raw JSON text)."""
    text = pattern if isinstance(pattern, str) else json.dumps(pattern)
    result = ev.test_event_pattern(EventPattern=text, Event=json.dumps(event))["Result"]
    assert isinstance(result, bool), f"TestEventPattern.Result must be a boolean, got {result!r}"
    return result


@tags("axis:happy-path", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """When an event pattern repeats a key, EventBridge uses only the last occurrence, at the top
    level and inside `detail`, so a hand-merged Health filter silently drops its earlier values.
    """
    ev = ctx.client("events")
    nested = ('{"source": ["aws.health"], "detail": {"eventTypeCategory": ["scheduledChange"], '
              '"eventTypeCategory": ["issue"]}}')
    top = '{"source": ["aws.ec2"], "source": ["aws.health"]}'

    issue = _health_envelope(eventTypeCategory="issue")
    scheduled = _health_envelope(eventTypeCategory="scheduledChange")
    from_ec2 = dict(_health_envelope(), source="aws.ec2")

    # Control: the de-duplicated forms give the verdicts the duplicated ones must reproduce.
    control = {"issue": _matches(ev, {"source": ["aws.health"],
                                      "detail": {"eventTypeCategory": ["issue"]}}, issue),
               "scheduled": _matches(ev, {"source": ["aws.health"],
                                          "detail": {"eventTypeCategory": ["issue"]}}, scheduled)}
    assert control == {"issue": True, "scheduled": False}, f"the control verdicts were {control!r}"

    verdicts = {
        "nested-last": _matches(ev, nested, issue),
        "nested-first": _matches(ev, nested, scheduled),
        "top-last": _matches(ev, top, issue),
        "top-first": _matches(ev, top, from_ec2),
    }
    assert verdicts == {"nested-last": True, "nested-first": False,
                        "top-last": True, "top-first": False}, (
        f"duplicate-key verdicts were {verdicts!r}; only the final occurrence of a key may count"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
