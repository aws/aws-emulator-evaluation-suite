"""room-journey-is-audited-call-by-call-with-read-only-flags."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "room-journey-is-audited-call-by-call-with-read-only-flags"
GROUP = "eventing"
SERVICES = ["cloudtrail", "ivschat"]

_SOURCE = "ivschat.amazonaws.com"
# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_DELIVERY_BUDGET_S = 900.0
_FIRST_PAUSE_S = 2.0
_MAX_PAUSE_S = 30.0


def _drop_room(ivschat, arn: str) -> None:
    """Delete the room; one the journey already deleted is gone."""
    try:
        ivschat.delete_room(identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _rid(response: dict) -> str:
    return response["ResponseMetadata"]["RequestId"]


def _delivered(ct, since: datetime.datetime, wanted: set[str]) -> dict[str, dict]:
    """The ivschat records CloudTrail has delivered for ``wanted`` request ids; a throttled
    lookup counts as nothing delivered yet."""
    found: dict[str, dict] = {}
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        )
        for page in pages:
            for ev in page["Events"]:
                rec = json.loads(ev["CloudTrailEvent"])
                if rec.get("requestID") in wanted:
                    found[rec["requestID"]] = rec
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return found


def _await_records(ct, since: datetime.datetime, wanted: set[str]) -> dict[str, dict]:
    """Poll event history until every wanted request id has its record, backing off from 2 s."""
    deadline = time.monotonic() + _DELIVERY_BUDGET_S
    pause = _FIRST_PAUSE_S
    found = _delivered(ct, since, wanted)
    while set(found) != wanted:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"within {_DELIVERY_BUDGET_S:.0f} s CloudTrail delivered {len(found)} of "
                f"{len(wanted)} ivschat records: {sorted(r['eventName'] for r in found.values())}"
            )
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)
        found = _delivered(ct, since, wanted)
    return found


@tags("axis:happy-path", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each call of a room's create, read, list, tag, update and delete journey is a CloudTrail
    management event from ivschat, flagged read-only exactly for the reads, naming the room; the
    deleted room then reads as not found.

    Reference: https://docs.aws.amazon.com/ivs/latest/LowLatencyUserGuide/cloudtrail.html
    """
    ivschat, ct = ctx.client("ivschat"), ctx.client("cloudtrail")
    room_name = ctx.unique_name("sim2real-ct-room-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    created = ivschat.create_room(name=room_name, maximumMessageLength=200, tags={"sim2real": CHECK})
    arn = created["arn"]
    ctx.on_cleanup(lambda a=arn: _drop_room(ivschat, a))
    assert re.fullmatch(
        rf"arn:aws(-[a-z]+)*:ivschat:{re.escape(ctx.region)}:{ctx.account}:room/[A-Za-z0-9]{{12}}",
        arn,
    ), f"CreateRoom returned an ARN of another shape ({len(arn)} chars)"
    assert arn.endswith(f"/{created['id']}"), (
        "CreateRoom ARN does not end in the room id it returned"
    )

    calls = {
        "CreateRoom": (_rid(created), False),
        "GetRoom": (_rid(ivschat.get_room(identifier=arn)), True),
        "ListRooms": (_rid(ivschat.list_rooms(name=room_name)), True),
        "TagResource": (_rid(ivschat.tag_resource(resourceArn=arn, tags={"stage": "audit"})), False),
        "ListTagsForResource": (_rid(ivschat.list_tags_for_resource(resourceArn=arn)), True),
        "UntagResource": (
            _rid(ivschat.untag_resource(resourceArn=arn, tagKeys=["stage"])),
            False,
        ),
        "UpdateRoom": (
            _rid(ivschat.update_room(identifier=arn, maximumMessageLength=321)),
            False,
        ),
        "DeleteRoom": (_rid(ivschat.delete_room(identifier=arn)), False),
    }
    try:
        after = ivschat.get_room(identifier=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err.get("Message")) == (
            "ResourceNotFoundException",
            f"Resource: {arn} not found",
        ), f"GetRoom after DeleteRoom answered {(err['Code'], err.get('Message'))!r}"
    else:
        raise AssertionError(f"GetRoom still returns the deleted room: {after.get('name')!r}")

    records = _await_records(ct, since, {rid for rid, _ in calls.values()})
    for op, (rid, read_only) in calls.items():
        rec = records[rid]
        assert rec["eventName"] == op, f"request of {op} was audited as {rec['eventName']!r}"
        assert rec["eventSource"] == _SOURCE, f"{op} eventSource: {rec['eventSource']!r}"
        assert rec["readOnly"] is read_only, f"{op} readOnly: {rec['readOnly']!r}, want {read_only}"
        assert rec["eventType"] == "AwsApiCall", f"{op} eventType: {rec['eventType']!r}"
        assert rec.get("errorCode") is None, f"{op} audited an error: {rec.get('errorCode')!r}"
        assert rec["awsRegion"] == ctx.region, f"{op} awsRegion: {rec['awsRegion']!r}"
        assert rec["recipientAccountId"] == ctx.account, f"{op} was filed in another account"

    def params(op: str) -> dict:
        return records[calls[op][0]]["requestParameters"]

    create_params = params("CreateRoom")
    assert create_params["name"] == room_name, f"CreateRoom name: {create_params['name']!r}"
    assert create_params["maximumMessageLength"] == 200, (
        f"CreateRoom maximumMessageLength: {create_params['maximumMessageLength']!r}"
    )
    created_arn = records[calls["CreateRoom"][0]]["responseElements"]["arn"]
    assert created_arn == arn, "CreateRoom responseElements name another room than it returned"
    for op in ("GetRoom", "UpdateRoom", "DeleteRoom"):
        assert params(op)["identifier"] == arn, f"{op} identifier is not the room"
    for op in ("TagResource", "ListTagsForResource", "UntagResource"):
        assert params(op)["resourceArn"] == arn, f"{op} resourceArn is not the room"
    assert params("ListRooms")["name"] == room_name, f"ListRooms name: {params('ListRooms')!r}"
    assert params("TagResource")["tags"] == {"stage": "audit"}, (
        f"TagResource tags: {params('TagResource').get('tags')!r}"
    )
    # A single tag key is recorded as a bare string, not a one-element list.
    assert params("UntagResource")["tagKeys"] == "stage", (
        f"UntagResource tagKeys: {params('UntagResource').get('tagKeys')!r}"
    )
    assert params("UpdateRoom")["maximumMessageLength"] == 321, (
        f"UpdateRoom maximumMessageLength: {params('UpdateRoom').get('maximumMessageLength')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
