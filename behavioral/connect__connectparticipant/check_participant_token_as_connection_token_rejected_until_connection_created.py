"""participant-token-as-connection-token-rejected-until-connection-created."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "participant-token-as-connection-token-rejected-until-connection-created"
GROUP = "chat"
SERVICES = ["connect", "connectparticipant"]

_DENIED = "User is not authorized to access this resource with an explicit deny in an identity-based policy"


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success is a failure of the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_instance(connect, instance_id):
    """Delete the instance and wait until a describe no longer finds it."""
    connect.delete_instance(InstanceId=instance_id)
    deadline = time.monotonic() + 50.0
    pause = 1.0
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance {instance_id} still described 50 s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _new_instance(ctx, connect):
    """An ACTIVE instance of the check's own, with its delete registered at once."""
    alias = ctx.unique_name("sim2real-xsvc-pt").lower()[:45]
    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED", InstanceAlias=alias,
        InboundCallsEnabled=False, OutboundCallsEnabled=False, Tags={"sim2real": CHECK},
    )
    instance_id = made["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_instance(connect, instance_id), "ResourceNotFoundException"))
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(420.0, left - 120.0))
    pause = 2.0
    while True:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError("instance still CREATION_IN_PROGRESS at the deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert status == "ACTIVE", f"new instance settled in {status!r}, expected 'ACTIVE'"
    return instance_id


def _holding_flow(connect, instance_id):
    """A flow that parks the chat in the instance's BasicQueue, so the chat stays open."""
    queues = [
        q for page in connect.get_paginator("list_queues").paginate(
            InstanceId=instance_id, QueueTypes=["STANDARD"])
        for q in page["QueueSummaryList"]
    ]
    basic = [q["Arn"] for q in queues if q.get("Name") == "BasicQueue"]
    assert len(basic) == 1, f"a new instance should hold one BasicQueue; queues were {[q.get('Name') for q in queues]!r}"
    content = {
        "Version": "2019-10-30",
        "StartAction": "park",
        "Actions": [
            {"Identifier": "park", "Type": "UpdateContactTargetQueue",
             "Parameters": {"QueueId": basic[0]},
             "Transitions": {"NextAction": "enqueue",
                             "Errors": [{"NextAction": "end", "ErrorType": "NoMatchingError"}]}},
            {"Identifier": "enqueue", "Type": "TransferContactToQueue", "Parameters": {},
             "Transitions": {"NextAction": "end",
                             "Errors": [{"NextAction": "end", "ErrorType": "QueueAtCapacity"},
                                        {"NextAction": "end", "ErrorType": "NoMatchingError"}]}},
            {"Identifier": "end", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
        ],
    }
    made = connect.create_contact_flow(
        InstanceId=instance_id, Name="hold-in-basic-queue", Type="CONTACT_FLOW",
        Content=json.dumps(content),
    )
    return made["ContactFlowId"]


def _messages(part, connection_token, want_id):
    """The chat's MESSAGE items once the one with ``want_id`` is visible in the transcript."""
    deadline = time.monotonic() + 60.0
    while True:
        items = part.get_transcript(ConnectionToken=connection_token, SortOrder="ASCENDING")["Transcript"]
        found = [i for i in items if i.get("Type") == "MESSAGE"]
        if any(i.get("Id") == want_id for i in found):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"message {want_id!r} never reached the transcript; items were {items!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """StartChatContact's ParticipantToken is refused as a connection token (AccessDeniedException)
    until CreateParticipantConnection exchanges it; the exchanged token then sends a message the
    transcript attributes to the participant StartChatContact returned, and the refused one is absent.
    """
    connect = ctx.client("connect")
    part = ctx.client("connectparticipant")

    instance_id = _new_instance(ctx, connect)
    flow_id = _holding_flow(connect, instance_id)

    started = connect.start_chat_contact(
        InstanceId=instance_id, ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "Shopper"},
    )
    contact_id = started["ContactId"]
    chat = {"open": True}
    ctx.on_cleanup(_teardown(
        lambda: chat["open"] and connect.stop_contact(InstanceId=instance_id, ContactId=contact_id),
        "ResourceNotFoundException", "ContactNotFoundException"))
    participant_id = started.get("ParticipantId")
    participant_token = started.get("ParticipantToken")
    for label, value, longest in (("ContactId", contact_id, 256), ("ParticipantId", participant_id, 256),
                                  ("ParticipantToken", participant_token, 1000)):
        assert isinstance(value, str) and 1 <= len(value) <= longest, (
            f"StartChatContact {label} should be a 1-{longest} character string, got {value!r}"
        )
    extra = sorted(k for k in ("ConnectionCredentials", "Websocket", "StreamingId") if k in started)
    assert extra == [], f"a chat started with neither ConnectionTypes nor streaming returned {extra!r}"

    body = ctx.unique_name("order-question")
    code, msg = _refusal(lambda: part.send_message(
        ConnectionToken=participant_token, ContentType="text/plain", Content=body))
    assert (code, msg) == ("AccessDeniedException", _DENIED), (
        f"SendMessage with the participant token gave {(code, msg)!r}"
    )

    opened = part.create_participant_connection(
        ParticipantToken=participant_token, Type=["CONNECTION_CREDENTIALS"])
    connection_token = opened["ConnectionCredentials"]["ConnectionToken"]
    assert isinstance(connection_token, str) and 1 <= len(connection_token) <= 1000, (
        f"ConnectionToken should be a 1-1000 character string, got {connection_token!r}"
    )
    assert connection_token != participant_token, "the connection token repeats the participant token"

    sent = part.send_message(ConnectionToken=connection_token, ContentType="text/plain", Content=body)
    message_id = sent["Id"]
    assert isinstance(message_id, str) and message_id, f"SendMessage returned Id {message_id!r}"

    found = _messages(part, connection_token, message_id)
    with_body = [i for i in found if i.get("Content") == body]
    assert [i.get("Id") for i in with_body] == [message_id], (
        f"the transcript should hold the accepted message once and the refused one not at all; "
        f"messages with that body were {with_body!r}"
    )
    item = with_body[0]
    seen = (item.get("ParticipantId"), item.get("ParticipantRole"), item.get("DisplayName"),
            item.get("ContactId"))
    assert seen == (participant_id, "CUSTOMER", "Shopper", contact_id), (
        f"transcript attribution (participant, role, name, contact) was {seen!r}"
    )

    connect.stop_contact(InstanceId=instance_id, ContactId=contact_id)
    chat["open"] = False
    late = None
    for attempt in range(10):
        try:
            part.send_message(ConnectionToken=connection_token, ContentType="text/plain", Content=body)
        except ClientError as exc:
            late = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        time.sleep(min(2.0 * 1.5 ** attempt, 10.0))
    assert late == ("AccessDeniedException", "Access denied"), (
        f"SendMessage on the stopped chat should be refused, got {late!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
