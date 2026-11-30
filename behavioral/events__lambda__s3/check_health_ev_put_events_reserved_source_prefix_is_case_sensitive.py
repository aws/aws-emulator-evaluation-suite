"""health-ev-put-events-reserved-source-prefix-is-case-sensitive."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-put-events-reserved-source-prefix-is-case-sensitive"
GROUP = "put-events-reserved-source-rejection"
SERVICES = ["events"]

#: The envelope EventBridge delivers for a real `aws.health` event, taken from the AWS Health
#: user guide's documented shape.
_PLACEHOLDER_ACCOUNT = "123456789012"


def _health_envelope(**overrides) -> dict:
    """One `AWS Health Event` envelope, as EventBridge delivers it to a target."""
    envelope = {
        "version": "0",
        "id": "7bf73129-1428-4cd3-a780-95db273d1602",
        "detail-type": "AWS Health Event",
        "source": "aws.health",
        "account": _PLACEHOLDER_ACCOUNT,
        "time": "2025-09-10T10:00:00Z",
        "region": "us-east-1",
        "resources": [],
        "detail": {
            "eventArn": "arn:aws:health:us-east-1::event/EC2/AWS_EC2_OPERATIONAL_ISSUE/EXAMPLE1",
            "service": "EC2",
            "eventTypeCode": "AWS_EC2_OPERATIONAL_ISSUE",
            "eventTypeCategory": "issue",
            "eventScopeCode": "PUBLIC",
            "startTime": "Wed, 10 Sep 2025 10:00:00 GMT",
            "statusCode": "open",
            "eventDescription": [
                {"language": "en_US", "latestDescription": "operational issue"}
            ],
            "affectedEntities": [],
        },
    }
    envelope.update(overrides)
    return envelope


def _error_code(fn) -> str:
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _matches(ev, pattern: dict, event: dict) -> bool:
    """Whether EventBridge's own matcher accepts `event` for `pattern`.

    TestEventPattern is the only way to grade a pattern against an `aws.health` event: DescribeEvents
    raises SubscriptionRequiredException here, and PutEvents refuses any caller-supplied `aws.`
    source, so no synthetic Health event can reach a bus.
    """
    return ev.test_event_pattern(
        EventPattern=json.dumps(pattern), Event=json.dumps(event)
    )["Result"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The reserved-source refusal matches the literal lowercase `aws.` prefix only: `aws.health` and
    `aws.sim2real.probe` are refused per entry, while upper-cased `AWS.HEALTH` is ACCEPTED and minted
    an EventId — yet does NOT match an `aws.health` EventPattern, so the two case rules diverge.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutEvents.html
    """
    ev = ctx.client("events")
    detail = json.dumps(_health_envelope()["detail"])

    def _put(source: str) -> dict:
        return ev.put_events(Entries=[{
            "Source": source, "DetailType": "AWS Health Event", "Detail": detail}])

    for reserved in ("aws.health", "aws.sim2real.probe"):
        response = _put(reserved)
        assert response["FailedEntryCount"] == 1, (
            f"PutEvents accepted the reserved source {reserved!r}: {response['Entries']!r}"
        )
        entry = response["Entries"][0]
        assert entry["ErrorCode"] == "NotAuthorizedForSourceException", (
            f"the refusal for {reserved!r} reports ErrorCode {entry.get('ErrorCode')!r}"
        )
        assert entry["ErrorMessage"] == "Not authorized for the source.", (
            f"the refusal for {reserved!r} reports ErrorMessage {entry.get('ErrorMessage')!r}"
        )

    upper = _put("AWS.HEALTH")
    assert upper["FailedEntryCount"] == 0, (
        f"PutEvents refused the upper-cased source 'AWS.HEALTH': {upper['Entries']!r}; real AWS "
        f"reserves only the literal lowercase 'aws.' prefix"
    )
    assert upper["Entries"][0].get("EventId"), (
        f"'AWS.HEALTH' was accepted without an EventId: {upper['Entries']!r}"
    )

    # The other half of the asymmetry: what is publishable does NOT match the aws.health pattern.
    assert not _matches(ev, {"source": ["aws.health"]}, _health_envelope(source="AWS.HEALTH")), (
        "'AWS.HEALTH' both publishes AND matches the aws.health pattern; in real AWS exactly one of "
        "those is true, which is why no synthetic Health event can be routed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
