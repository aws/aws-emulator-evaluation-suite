"""cancel-participant-authentication-unissued-session-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-participant-authentication-unissued-session-rejected"
GROUP = "data-plane"
SERVICES = ["connectparticipant"]

_TAG = {"sim2real": "connectparticipant-cancel-authentication"}


def _code_and_message(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _remove_instance(connect, instance_id: str) -> None:
    """DeleteInstance, retried while a fresh instance settles, then polled until it is not found."""
    for attempt in range(10):
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return
            if _code(exc) != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 30))
    deadline = time.monotonic() + 300
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("Connect instance still described 300s after DeleteInstance")
        time.sleep(2)


def _active_instance(ctx, connect) -> str:
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cpauth-").lower()[:45],
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags=_TAG,
    )["Id"]
    ctx.on_cleanup(lambda i=instance_id: _remove_instance(connect, i))
    deadline = time.monotonic() + 300
    while True:
        state = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if state != "CREATION_IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError("Connect instance did not leave CREATION_IN_PROGRESS within 300s")
        time.sleep(2)
    assert state == "ACTIVE", f"new Connect instance reached {state!r}, expected 'ACTIVE'"
    return instance_id


def _holding_flow(queue_arn: str) -> str:
    """Greet, then hold the chat in an unstaffed queue; any error ends the chat."""
    ids = {k: str(uuid.uuid5(uuid.NAMESPACE_DNS, f"cpauth.{k}.example.com")) for k in ("hello", "queue", "hold", "bye")}
    fallthrough = [{"NextAction": ids["bye"], "ErrorType": "NoMatchingError"}]
    return json.dumps(
        {
            "Version": "2019-10-30",
            "StartAction": ids["hello"],
            "Actions": [
                {
                    "Identifier": ids["hello"],
                    "Type": "MessageParticipant",
                    "Parameters": {"Text": "One moment please."},
                    "Transitions": {"NextAction": ids["queue"], "Errors": fallthrough, "Conditions": []},
                },
                {
                    "Identifier": ids["queue"],
                    "Type": "UpdateContactTargetQueue",
                    "Parameters": {"QueueId": queue_arn},
                    "Transitions": {"NextAction": ids["hold"], "Errors": fallthrough, "Conditions": []},
                },
                {
                    "Identifier": ids["hold"],
                    "Type": "TransferContactToQueue",
                    "Parameters": {},
                    "Transitions": {
                        "NextAction": ids["bye"],
                        "Errors": [{"NextAction": ids["bye"], "ErrorType": "QueueAtCapacity"}] + fallthrough,
                        "Conditions": [],
                    },
                },
                {"Identifier": ids["bye"], "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
            ],
        }
    )


def _transcript(cp, token: str) -> list:
    """Every transcript item, following NextToken to the last page."""
    items, kwargs = [], {"ConnectionToken": token, "MaxResults": 100}
    for _ in range(20):
        page = cp.get_transcript(**kwargs)
        items.extend(page["Transcript"])
        if not page.get("NextToken"):
            return items
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("GetTranscript still returned a NextToken after 20 pages")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CancelParticipantAuthentication answers a SessionId this chat never issued with ValidationException,
    and that refusal neither disconnects the chat nor stops it taking messages. Cancelling an issued
    session needs an Authenticate Customer flow and is not graded here."""
    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")

    instance_id = _active_instance(ctx, connect)
    queues = [
        q
        for page in connect.get_paginator("list_queues").paginate(InstanceId=instance_id, QueueTypes=["STANDARD"])
        for q in page["QueueSummaryList"]
    ]
    assert queues, "the new instance listed no STANDARD queue"
    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-cpauth-flow-"),
        Type="CONTACT_FLOW",
        Status="PUBLISHED",
        Content=_holding_flow(sorted(queues, key=lambda q: q["Name"])[0]["Arn"]),
        Tags=_TAG,
    )["ContactFlowId"]
    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "sim2real-shopper"},
        ChatDurationInMinutes=60,
    )
    token = cp.create_participant_connection(
        ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
    )["ConnectionCredentials"]["ConnectionToken"]

    before = cp.send_message(ContentType="text/plain", Content="before the cancel", ConnectionToken=token)["Id"]

    unissued = str(uuid.uuid4())
    got = _code_and_message(lambda: cp.cancel_participant_authentication(SessionId=unissued, ConnectionToken=token))
    assert got == ("ValidationException", _UNISSUED), f"cancelling an unissued session answered {got!r}"

    contact = connect.describe_contact(InstanceId=instance_id, ContactId=chat["ContactId"])["Contact"]
    assert "DisconnectTimestamp" not in contact, (
        f"the chat was disconnected after the refused cancel: {contact.get('DisconnectReason')!r}"
    )

    after = cp.send_message(ContentType="text/plain", Content="after the cancel", ConnectionToken=token)["Id"]
    deadline = time.monotonic() + 60
    while True:
        ids = {i["Id"] for i in _transcript(cp, token)}
        if {before, after} <= ids or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert {before, after} <= ids, f"transcript missing a sent message: before={before in ids}, after={after in ids}"


#: AWS's message for a SessionId of the right length that no authentication flow issued.
_UNISSUED = "Specified request parameter(s) are invalid."


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
