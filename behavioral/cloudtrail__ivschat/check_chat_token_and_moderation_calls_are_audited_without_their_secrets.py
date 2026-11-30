"""chat-token-and-moderation-calls-are-audited-without-their-secrets."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chat-token-and-moderation-calls-are-audited-without-their-secrets"
GROUP = "eventing"
SERVICES = ["cloudtrail", "ivschat"]

_SOURCE = "ivschat.amazonaws.com"
# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_DELIVERY_BUDGET_S = 900.0
_FIRST_PAUSE_S = 2.0
_MAX_PAUSE_S = 30.0
_HIDDEN = "***"


def _remove_room(ivschat, arn: str) -> None:
    """Delete the room, treating an already-absent room as done."""
    try:
        ivschat.delete_room(identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _lookup(ct, since: datetime.datetime, ids: set[str]) -> dict[str, dict]:
    """Delivered ivschat records keyed by request id, limited to ``ids``; throttled reads see none."""
    seen: dict[str, dict] = {}
    try:
        for page in ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        ):
            for item in page["Events"]:
                body = json.loads(item["CloudTrailEvent"])
                if body.get("requestID") in ids:
                    seen[body["requestID"]] = body
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return seen


def _wait_for_audit(ct, since: datetime.datetime, ids: set[str]) -> dict[str, dict]:
    """Read event history until all ``ids`` are present, doubling the pause from 2 s up to 30 s."""
    stop = time.monotonic() + _DELIVERY_BUDGET_S
    pause = _FIRST_PAUSE_S
    seen = _lookup(ct, since, ids)
    while len(seen) < len(ids):
        if time.monotonic() > stop:
            names = sorted(r["eventName"] for r in seen.values())
            raise AssertionError(f"after {_DELIVERY_BUDGET_S:.0f} s only {names} were audited")
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)
        seen = _lookup(ct, since, ids)
    return seen


@tags("axis:happy-path", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateChatToken, SendEvent, DisconnectUser and DeleteMessage are audited as ivschat write
    events on the room, with the user id, token attributes and minted token hidden from the record.

    Reference: https://docs.aws.amazon.com/ivs/latest/LowLatencyUserGuide/cloudtrail.html
    """
    ivschat, ct = ctx.client("ivschat"), ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    room = ivschat.create_room(name=ctx.unique_name("sim2real-ct-chat-"), tags={"sim2real": CHECK})
    arn = room["arn"]
    ctx.on_cleanup(lambda a=arn: _remove_room(ivschat, a))
    assert re.fullmatch(
        rf"arn:aws(-[a-z]+)*:ivschat:{re.escape(ctx.region)}:{ctx.account}:room/[A-Za-z0-9]{{12}}",
        arn,
    ), f"CreateRoom returned an ARN of another shape ({len(arn)} chars)"
    assert arn.endswith(f"/{room['id']}"), "CreateRoom ARN does not end in the room id it returned"

    viewer = ctx.unique_name("viewer-")
    badge = ctx.unique_name("badge-")
    token = ivschat.create_chat_token(
        roomIdentifier=arn,
        userId=viewer,
        capabilities=["SEND_MESSAGE"],
        sessionDurationInMinutes=30,
        attributes={"badge": badge},
    )
    assert token["token"], "CreateChatToken returned no token"
    sent = ivschat.send_event(roomIdentifier=arn, eventName="app:audit-ping", attributes={"n": "1"})
    assert re.fullmatch(r"[A-Za-z0-9]{12}", sent["id"]), (
        f"SendEvent id is not 12 alphanumerics ({len(sent['id'])} chars)"
    )
    kicked = ivschat.disconnect_user(roomIdentifier=arn, userId=viewer, reason="audit-kick")
    removed = ivschat.delete_message(roomIdentifier=arn, id=sent["id"], reason="audit-remove")
    ops = {
        "CreateChatToken": token["ResponseMetadata"]["RequestId"],
        "SendEvent": sent["ResponseMetadata"]["RequestId"],
        "DisconnectUser": kicked["ResponseMetadata"]["RequestId"],
        "DeleteMessage": removed["ResponseMetadata"]["RequestId"],
    }

    audit = _wait_for_audit(ct, since, set(ops.values()))
    for op, rid in ops.items():
        rec = audit[rid]
        assert rec["eventName"] == op, f"{op} was audited as {rec['eventName']!r}"
        assert rec["eventSource"] == _SOURCE, f"{op} eventSource: {rec['eventSource']!r}"
        assert rec["readOnly"] is False, f"{op} readOnly: {rec['readOnly']!r}"
        assert rec.get("errorCode") is None, f"{op} audited an error: {rec.get('errorCode')!r}"
        assert rec["requestParameters"]["roomIdentifier"] == arn, f"{op} names another room"
        text = json.dumps(rec)
        assert viewer not in text, f"{op} record carries the user id in clear"
        assert token["token"] not in text, f"{op} record carries the chat token in clear"

    token_params = audit[ops["CreateChatToken"]]["requestParameters"]
    assert token_params["userId"] == _HIDDEN, f"CreateChatToken userId: {token_params['userId']!r}"
    assert token_params["attributes"] == _HIDDEN, (
        f"CreateChatToken attributes: {token_params['attributes']!r}"
    )
    assert badge not in json.dumps(token_params), "CreateChatToken attributes leaked into the record"
    assert token_params["capabilities"] == ["SEND_MESSAGE"], (
        f"CreateChatToken capabilities: {token_params['capabilities']!r}"
    )
    assert token_params["sessionDurationInMinutes"] == 30, (
        f"CreateChatToken sessionDurationInMinutes: {token_params['sessionDurationInMinutes']!r}"
    )
    token_out = audit[ops["CreateChatToken"]]["responseElements"]
    assert token_out["token"] == _HIDDEN, "CreateChatToken token is not masked in the record"
    assert "tokenExpirationTime" in token_out, f"CreateChatToken response audited as {token_out!r}"
    kick_params = audit[ops["DisconnectUser"]]["requestParameters"]
    assert kick_params["userId"] == _HIDDEN, f"DisconnectUser userId: {kick_params['userId']!r}"
    assert kick_params["reason"] == "audit-kick", f"DisconnectUser reason: {kick_params['reason']!r}"
    delete_params = audit[ops["DeleteMessage"]]["requestParameters"]
    assert delete_params["id"] == sent["id"], "DeleteMessage names another message than SendEvent minted"
    send_params = audit[ops["SendEvent"]]["requestParameters"]
    assert send_params["eventName"] == "app:audit-ping", f"SendEvent eventName: {send_params!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
