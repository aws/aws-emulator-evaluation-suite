"""health-ev-put-events-failed-entry-count-tallies-every-refusal-in-a-mixed-batch."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "health-ev-put-events-failed-entry-count-tallies-every-refusal-in-a-mixed-batch"
GROUP = "put-events"
SERVICES = ["events"]


def _health_detail() -> str:
    """The `detail` JSON EventBridge delivers for a real `aws.health` event, taken from the AWS
    Health user guide's documented shape. `us-east-1` is the Region baked into that documented
    example `eventArn`, not the Region this check runs against.
    """
    return json.dumps({
        "eventArn": "arn:aws:health:us-east-1::event/EC2/AWS_EC2_OPERATIONAL_ISSUE/EXAMPLE1",
        "service": "EC2",
        "eventTypeCode": "AWS_EC2_OPERATIONAL_ISSUE",
        "eventTypeCategory": "issue",
        "eventScopeCode": "PUBLIC",
        "startTime": "Wed, 10 Sep 2025 10:00:00 GMT",
        "statusCode": "open",
        "eventDescription": [{"language": "en_US", "latestDescription": "operational issue"}],
        "affectedEntities": [],
    })


def _entry(source: str, detail: str) -> dict:
    return {"Source": source, "DetailType": "AWS Health Event", "Detail": detail}


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutEvents batch mixing a reserved-source refusal, a malformed-Detail refusal and a
    publishable entry reports FailedEntryCount 3 of 4: the two refusal KINDS tally together, each
    keeping its own exact ErrorCode/ErrorMessage, while the entry between them still mints an EventId.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutEvents.html
    """
    ev = ctx.client("events")
    detail = _health_detail()
    source = ctx.unique_name("sim2real.behav.source.")

    response = ev.put_events(Entries=[
        _entry("aws.health", detail),
        _entry(source, "not valid json"),
        _entry(source, detail),
        _entry("aws.sim2real.probe", detail),
    ])
    assert response["FailedEntryCount"] == 3, (
        f"a batch with a reserved-source refusal, a malformed-Detail refusal and one publishable "
        f"entry reported FailedEntryCount {response['FailedEntryCount']!r}, expected 3"
    )
    entries = response["Entries"]
    assert len(entries) == 4, (
        f"a four-entry request came back with {len(entries)} results: {entries!r}; real AWS keeps "
        f"the lists positionally aligned rather than compacting or truncating them"
    )

    for i in (0, 3):
        assert entries[i].get("ErrorCode") == "NotAuthorizedForSourceException", (
            f"result {i} reports {entries[i]!r}; the reserved-source entry at that position must be "
            f"refused with NotAuthorizedForSourceException"
        )
        assert entries[i].get("ErrorMessage") == "Not authorized for the source.", (
            f"result {i} reports ErrorMessage {entries[i].get('ErrorMessage')!r}; real AWS reports "
            f"'Not authorized for the source.'"
        )
        assert "EventId" not in entries[i], f"the refused result {i} carries an EventId: {entries[i]!r}"

    assert entries[1].get("ErrorCode") == "MalformedDetail", (
        f"result 1 reports {entries[1]!r}; the entry with a non-JSON Detail must be refused with "
        f"MalformedDetail, independently of the reserved-source refusals elsewhere in the batch"
    )
    assert entries[1].get("ErrorMessage") == "Detail is malformed.", (
        f"result 1 reports ErrorMessage {entries[1].get('ErrorMessage')!r}; real AWS reports "
        f"'Detail is malformed.'"
    )
    assert "EventId" not in entries[1], f"the malformed result 1 carries an EventId: {entries[1]!r}"

    assert entries[2].get("EventId"), (
        f"result 2 reports {entries[2]!r}; the publishable entry sits between two different "
        f"refusal kinds and must still mint its own EventId"
    )
    assert "ErrorCode" not in entries[2], (
        f"the accepted result carries an ErrorCode: {entries[2]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
