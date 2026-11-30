"""send-event-message-content-type-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-event-message-content-type-rejected"
GROUP = "validation"
SERVICES = ["connectparticipant"]

_EVENT_TYPES = (
    "application/vnd.amazonaws.connect.event.typing,"
    "application/vnd.amazonaws.connect.event.connection.acknowledged,"
    "application/vnd.amazonaws.connect.event.message.read,"
    "application/vnd.amazonaws.connect.event.message.delivered"
)
_TYPING = "application/vnd.amazonaws.connect.event.typing"
_ITEM_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendEvent refuses a message content type with ValidationException listing the event types,
    and the refused text never reaches the transcript, while SendMessage accepts that same text.

    Reference: https://docs.aws.amazon.com/connect-participant/latest/APIReference/API_SendEvent.html
    """
    cp = ctx.client("connectparticipant")
    token = _open_chat(ctx)

    typing = cp.send_event(ConnectionToken=token, ContentType=_TYPING)
    assert _ITEM_ID.fullmatch(typing.get("Id") or ""), f"a typing event's Id is not a UUID: {typing!r}"

    refused_text = f"event-body-{uuid.uuid4().hex[:8]}"
    got = _refusal(lambda: cp.send_event(ConnectionToken=token, ContentType="text/plain", Content=refused_text))
    want = (
        "ValidationException",
        f"Unsupported value for field: [ContentType] specified, supported value(s) [{_EVENT_TYPES}]",
    )
    assert got == want, f"SendEvent with text/plain answered {got!r}, expected {want!r}"

    # The same content type and the same text are a legal SendMessage, read back exactly once.
    sent = cp.send_message(ConnectionToken=token, ContentType="text/plain", Content=refused_text)
    assert _ITEM_ID.fullmatch(sent.get("Id") or ""), f"SendMessage's Id is not a UUID: {sent!r}"
    assert sent["Id"] != typing["Id"], f"SendMessage reused the typing event's Id: {sent!r}"
    items = _await_item(ctx, cp, token, sent["Id"])
    landed = [(i.get("Id"), i.get("Type"), i.get("ContentType")) for i in items if i.get("Content") == refused_text]
    assert landed == [(sent["Id"], "MESSAGE", "text/plain")], (
        f"the text refused by SendEvent and then sent by SendMessage reads back as {landed!r}; "
        "expected exactly the one SendMessage item"
    )


def _refusal(call):
    """(code, message) of the refusal ``call`` draws; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _transcript(cp, token):
    items, nxt = [], None
    for _ in range(20):
        page = cp.get_transcript(ConnectionToken=token, MaxResults=100, **({"NextToken": nxt} if nxt else {}))
        items.extend(page["Transcript"])
        nxt = page.get("NextToken")
        if not nxt:
            return items
    raise AssertionError("the transcript did not end within 20 pages")


def _await_item(ctx, cp, token, item_id):
    """The whole transcript once it holds ``item_id``."""
    left = ctx.time_left()
    end = time.monotonic() + (60.0 if left is None else min(60.0, max(5.0, left - 120.0)))
    while True:
        items = _transcript(cp, token)
        if any(i.get("Id") == item_id for i in items):
            return items
        if time.monotonic() > end:
            raise AssertionError(f"message {item_id} never reached the transcript; it holds {items!r}")
        time.sleep(2)


def _remove_instance(connect, instance_id):
    """Delete the instance and wait until DescribeInstance no longer finds it."""
    end = time.monotonic() + 300
    while True:
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A just-created instance refuses deletion until it settles.
            if code != "InvalidRequestException" or time.monotonic() > end:
                raise
            time.sleep(2)
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"Connect instance still present 300s after DeleteInstance: {instance_id}")
        time.sleep(2)


def _open_chat(ctx):
    """A customer ConnectionToken on a chat parked in the instance's own queue."""
    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cpev-"),
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _remove_instance(connect, iid))
    left = ctx.time_left()
    end = time.monotonic() + (300.0 if left is None else min(300.0, max(10.0, left - 150.0)))
    while True:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            break
        if time.monotonic() > end:
            raise AssertionError("the Connect instance stayed CREATION_IN_PROGRESS")
        time.sleep(2)
    assert status == "ACTIVE", f"the Connect instance settled at {status!r}, not ACTIVE"

    queue = connect.list_queues(InstanceId=instance_id, QueueTypes=["STANDARD"])["QueueSummaryList"][0]
    route, park, hang_up = (str(uuid.uuid4()) for _ in range(3))
    flow = {
        "Version": "2019-10-30",
        "StartAction": route,
        "Actions": [
            {
                "Identifier": route,
                "Type": "UpdateContactTargetQueue",
                "Parameters": {"QueueId": queue["Arn"]},
                "Transitions": {"NextAction": park, "Errors": [{"NextAction": hang_up, "ErrorType": "NoMatchingError"}]},
            },
            {
                "Identifier": park,
                "Type": "TransferContactToQueue",
                "Parameters": {},
                "Transitions": {
                    "NextAction": hang_up,
                    "Errors": [
                        {"NextAction": hang_up, "ErrorType": "QueueAtCapacity"},
                        {"NextAction": hang_up, "ErrorType": "NoMatchingError"},
                    ],
                },
            },
            {"Identifier": hang_up, "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
        ],
    }
    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-cpev-flow-"),
        Type="CONTACT_FLOW",
        Content=json.dumps(flow),
    )["ContactFlowId"]
    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "Event Tester"},
        ChatDurationInMinutes=60,
    )
    conn = cp.create_participant_connection(
        ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
    )
    return conn["ConnectionCredentials"]["ConnectionToken"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
