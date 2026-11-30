"""health-ev-affected-entity-filter-matches-any-element-of-the-entity-array."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-affected-entity-filter-matches-any-element-of-the-entity-array"
GROUP = "event-pattern-array-matching"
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
    """A nested filter on `detail.affectedEntities.entityValue` matches a Health event when ANY
    element of the entity array carries the value, and misses when none does or the array is empty.
    """
    ev = ctx.client("events")
    pattern = {"source": ["aws.health"],
               "detail": {"affectedEntities": {"entityValue": ["i-0abc1234def567890"]}}}

    def entities(*values: str) -> list:
        return [{"entityValue": v, "status": "IMPAIRED"} for v in values]

    verdicts = {
        "only": _matches(ev, pattern, _health_envelope(affectedEntities=entities(
            "i-0abc1234def567890"))),
        "last-of-three": _matches(ev, pattern, _health_envelope(affectedEntities=entities(
            "i-0111111111111111a", "i-0222222222222222b", "i-0abc1234def567890"))),
        "none-of-two": _matches(ev, pattern, _health_envelope(affectedEntities=entities(
            "i-0111111111111111a", "i-0222222222222222b"))),
        "empty": _matches(ev, pattern, _health_envelope(affectedEntities=[])),
        "other-key": _matches(ev, pattern, _health_envelope(affectedEntities=[
            {"entityArn": "i-0abc1234def567890"}])),
    }
    assert verdicts == {"only": True, "last-of-three": True, "none-of-two": False,
                        "empty": False, "other-key": False}, (
        f"array-of-objects verdicts were {verdicts!r}; an element anywhere in the array must match, "
        f"and only under the named key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
