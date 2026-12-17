"""chat-websocket-url-delivers-messages-without-participant-connection."""
from __future__ import annotations

import json
import ssl
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chat-websocket-url-delivers-messages-without-participant-connection"
GROUP = "chat"
SERVICES = ["connect", "connectparticipant"]


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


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
    alias = ctx.unique_name("sim2real-xsvc-ws").lower()[:45]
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


def _frame_with(sock, want_id):
    """Frames read off the socket until an aws/chat frame carries message ``want_id``."""
    frames = []
    deadline = time.monotonic() + 45.0
    while time.monotonic() < deadline:
        raw = sock.recv()
        frame = json.loads(raw)
        frames.append(frame.get("topic"))
        if frame.get("topic") != "aws/chat":
            continue
        event = json.loads(frame["content"])
        if event.get("Id") == want_id:
            return frame, event
    raise AssertionError(f"message {want_id!r} never arrived on the websocket; topics seen {frames!r}")


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A chat started with ConnectionTypes WEBSOCKET returns a websocket URL that subscribes to the
    chat and receives the customer's own message, with no CreateParticipantConnection call; a chat
    asking only for CONNECTION_CREDENTIALS gets a connection token and no websocket.
    """
    import websocket

    connect = ctx.client("connect")
    part = ctx.client("connectparticipant")

    instance_id = _new_instance(ctx, connect)
    flow_id = _holding_flow(connect, instance_id)

    def start(types):
        answer = connect.start_chat_contact(
            InstanceId=instance_id, ContactFlowId=flow_id,
            ParticipantDetails={"DisplayName": "Visitor"}, ConnectionTypes=types,
        )
        ctx.on_cleanup(_teardown(
            lambda cid=answer["ContactId"]: connect.stop_contact(InstanceId=instance_id, ContactId=cid),
            "ResourceNotFoundException", "ContactNotFoundException"))
        return answer

    token_only = start(["CONNECTION_CREDENTIALS"])
    keys = sorted(k for k in ("ConnectionCredentials", "Websocket", "StreamingId") if k in token_only)
    assert keys == ["ConnectionCredentials"], (
        f"a CONNECTION_CREDENTIALS-only chat returned connection members {keys!r}"
    )

    chat = start(["WEBSOCKET", "CONNECTION_CREDENTIALS"])
    contact_id = chat["ContactId"]
    participant_id = chat["ParticipantId"]
    for label, value in (("ContactId", contact_id), ("ParticipantId", participant_id)):
        assert isinstance(value, str) and 1 <= len(value) <= 256, (
            f"{label} should be a 1-256 character string, got {value!r}"
        )
    assert "StreamingId" not in chat, f"a chat without streaming returned StreamingId: {chat.get('StreamingId')!r}"
    url = chat.get("Websocket", {}).get("Url")
    assert isinstance(url, str) and url.startswith("wss://") and len(url) <= 2000, (
        f"Websocket.Url should be a wss:// URL of at most 2000 characters, got {url!r}"
    )
    assert chat["Websocket"].get("ConnectionExpiry"), f"Websocket carried no ConnectionExpiry: {chat['Websocket']!r}"
    connection_token = chat.get("ConnectionCredentials", {}).get("ConnectionToken")
    assert isinstance(connection_token, str) and 1 <= len(connection_token) <= 1000, (
        f"ConnectionToken should be a 1-1000 character string, got {connection_token!r}"
    )

    sock = websocket.create_connection(
        ctx.endpoint_url(url), timeout=20, sslopt={"context": _ssl_context(ctx.http_verify)})
    try:
        sock.send(json.dumps({"topic": "aws/subscribe", "content": {"topics": ["aws/chat"]}}))
        ack = json.loads(sock.recv())
        assert ack == {"topic": "aws/subscribe", "content": {"status": "success", "topics": ["aws/chat"]}}, (
            f"the subscribe request was answered with {ack!r}"
        )
        text = ctx.unique_name("delivery-window")
        sent = part.send_message(ConnectionToken=connection_token, ContentType="text/plain", Content=text)
        message_id = sent.get("Id")
        assert isinstance(message_id, str) and 1 <= len(message_id) <= 256, (
            f"SendMessage Id should be a 1-256 character string, got {message_id!r}"
        )
        frame, event = _frame_with(sock, message_id)
    finally:
        sock.close()

    assert frame.get("contentType") == "application/json", f"chat frame contentType was {frame.get('contentType')!r}"
    seen = (event.get("Type"), event.get("Content"), event.get("ContentType"), event.get("ParticipantId"),
            event.get("ParticipantRole"), event.get("ContactId"))
    expected = ("MESSAGE", text, "text/plain", participant_id, "CUSTOMER", contact_id)
    assert seen == expected, f"the websocket event (type, content, type, participant, role, contact) was {seen!r}"

    deadline = time.monotonic() + 60.0
    while True:
        items = part.get_transcript(ConnectionToken=connection_token)["Transcript"]
        stored = [(i.get("Id"), i.get("Content")) for i in items if i.get("Type") == "MESSAGE"]
        if stored or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert stored == [(message_id, text)], f"the transcript's messages were {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
