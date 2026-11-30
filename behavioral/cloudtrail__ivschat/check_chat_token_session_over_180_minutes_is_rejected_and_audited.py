"""chat-token-session-over-180-minutes-is-rejected-and-audited."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chat-token-session-over-180-minutes-is-rejected-and-audited"
GROUP = "eventing"
SERVICES = ["cloudtrail", "ivschat"]

_SOURCE = "ivschat.amazonaws.com"
# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_DELIVERY_BUDGET_S = 900.0
_FIRST_PAUSE_S = 2.0
_MAX_PAUSE_S = 30.0
_LIMIT = 180


def _refused(fn) -> tuple[tuple[str, str], str]:
    """``((code, message), request id)`` of the refusal ``fn`` raised; success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return (e["Code"], e.get("Message", "")), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the call was expected to be refused and returned {result!r}")


def _room_gone(ivschat, arn: str) -> None:
    try:
        ivschat.delete_room(identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _find(ct, since: datetime.datetime, ids: set[str]) -> dict[str, dict]:
    """Records ivschat delivered for request ids in ``ids``; a throttled lookup yields none."""
    hits: dict[str, dict] = {}
    try:
        for page in ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        ):
            for e in page["Events"]:
                r = json.loads(e["CloudTrailEvent"])
                if r.get("requestID") in ids:
                    hits[r["requestID"]] = r
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return hits


def _await(ct, since: datetime.datetime, ids: set[str]) -> dict[str, dict]:
    """Repeat the lookup until all ``ids`` resolve, pausing 2 s and doubling to at most 30 s."""
    end = time.monotonic() + _DELIVERY_BUDGET_S
    pause = _FIRST_PAUSE_S
    hits = _find(ct, since, ids)
    while set(hits) != ids:
        if time.monotonic() > end:
            raise AssertionError(
                f"{len(hits)} of {len(ids)} CreateChatToken records after {_DELIVERY_BUDGET_S:.0f} s"
            )
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)
        hits = _find(ct, since, ids)
    return hits


@tags("axis:rejection", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A chat token for 181 minutes is refused with ValidationException while 180 is issued, and
    CloudTrail audits both CreateChatToken calls: the refused one with its code and message.

    Reference: https://docs.aws.amazon.com/ivs/latest/LowLatencyUserGuide/cloudtrail.html
    """
    ivschat, ct = ctx.client("ivschat"), ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    arn = ivschat.create_room(name=ctx.unique_name("sim2real-ct-tok-"), tags={"sim2real": CHECK})[
        "arn"
    ]
    ctx.on_cleanup(lambda a=arn: _room_gone(ivschat, a))
    assert re.fullmatch(
        rf"arn:aws(-[a-z]+)*:ivschat:{re.escape(ctx.region)}:{ctx.account}:room/[A-Za-z0-9]{{12}}",
        arn,
    ), f"CreateRoom returned an ARN of another shape ({len(arn)} chars)"

    issued = ivschat.create_chat_token(
        roomIdentifier=arn, userId="audit-member", sessionDurationInMinutes=_LIMIT
    )
    assert issued["token"], f"a {_LIMIT}-minute token request returned no token"
    expected = (
        "ValidationException",
        f"CreateChatToken.sessionDurationInMinutes is required to have a maximum value of "
        f"{float(_LIMIT)}, found {float(_LIMIT + 1)}",
    )
    got, refused_rid = _refused(
        lambda: ivschat.create_chat_token(
            roomIdentifier=arn, userId="audit-member", sessionDurationInMinutes=_LIMIT + 1
        )
    )
    assert got == expected, f"{_LIMIT + 1} minutes answered {got!r}"

    issued_rid = issued["ResponseMetadata"]["RequestId"]
    records = _await(ct, since, {issued_rid, refused_rid})
    ok, bad = records[issued_rid], records[refused_rid]
    for label, rec, minutes in (("issued", ok, _LIMIT), ("refused", bad, _LIMIT + 1)):
        assert rec["eventName"] == "CreateChatToken", f"{label} audited as {rec['eventName']!r}"
        assert rec["eventSource"] == _SOURCE, f"{label} eventSource: {rec['eventSource']!r}"
        assert rec["readOnly"] is False, f"{label} readOnly: {rec['readOnly']!r}"
        params = rec["requestParameters"]
        assert params["roomIdentifier"] == arn, f"{label} record names another room"
        assert params["sessionDurationInMinutes"] == minutes, (
            f"{label} sessionDurationInMinutes audited as {params['sessionDurationInMinutes']!r}"
        )
    assert ok.get("errorCode") is None, f"the issued token audited {ok.get('errorCode')!r}"
    answer = bad["responseElements"]
    assert (bad.get("errorCode"), answer["Message"]) == expected, (
        f"the refused token audited {(bad.get('errorCode'), answer.get('Message'))!r}"
    )
    assert answer["Code"] == expected[0], f"refused answer code audited as {answer['Code']!r}"
    assert answer["Details"]["reason"] == "FIELD_VALIDATION_FAILED", (
        f"refused answer details audited as {answer['Details']!r}"
    )
    assert "token" not in answer, "the refused call audited a token"
    assert ok["responseElements"]["token"] == "***", "the issued token is not masked in its record"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
