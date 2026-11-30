"""send-event-read-receipt-malformed-content-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-event-read-receipt-malformed-content-rejected"
GROUP = "validation"
SERVICES = ["connectparticipant"]

_READ = "application/vnd.amazonaws.connect.event.message.read"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A read receipt whose JSON lacks the messageId key is refused with ValidationException and
    marks nothing read; the same receipt keyed messageId records the reader on that message.

    Reference: https://docs.aws.amazon.com/connect-participant/latest/APIReference/API_SendEvent.html
    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/message-receipts.html
    """
    cp = ctx.client("connectparticipant")
    token, reader = _open_chat(ctx)
    assert _UUID.fullmatch(reader or ""), f"StartChatContact's ParticipantId is not a UUID: {reader!r}"

    first = cp.send_message(ConnectionToken=token, ContentType="text/plain", Content="first line")["Id"]
    second = cp.send_message(ConnectionToken=token, ContentType="text/plain", Content="second line")["Id"]
    for item_id in (first, second):
        assert _UUID.fullmatch(item_id or ""), f"SendMessage's Id is not a UUID: {item_id!r}"
    assert first != second, "two SendMessage calls returned the same Id"

    # Positive control on the same chat: a well-formed receipt for the first message.
    cp.send_event(ConnectionToken=token, ContentType=_READ, Content=json.dumps({"messageId": first}))
    began = time.monotonic()
    items = _await(ctx, lambda: _transcript(cp, token), lambda its: _read_by(its, first), "first message read")
    latency = time.monotonic() - began
    sender = _item(items, first).get("ParticipantId")
    assert sender == reader, "the first message's ParticipantId is not the participant StartChatContact returned"
    assert _read_by(items, first) == [reader], (
        f"the first message's readers are {_read_by(items, first)!r}, expected only the customer participant"
    )

    got = _refusal(
        lambda: cp.send_event(ConnectionToken=token, ContentType=_READ, Content=json.dumps({"messageID": second}))
    )
    want = ("ValidationException", "Specified request parameter(s) are invalid.")
    assert got == want, f"a receipt keyed messageID answered {got!r}, expected {want!r}"

    window = max(10.0, 3 * latency)
    end = time.monotonic() + window
    while True:
        marked = _read_by(_transcript(cp, token), second)
        assert marked == [], f"the refused receipt marked the second message read by {marked!r}"
        if time.monotonic() >= end:
            break
        time.sleep(2)

    cp.send_event(ConnectionToken=token, ContentType=_READ, Content=json.dumps({"messageId": second}))
    items = _await(ctx, lambda: _transcript(cp, token), lambda its: _read_by(its, second), "second message read")
    assert _read_by(items, second) == [reader], (
        f"after the corrected receipt the second message's readers are {_read_by(items, second)!r}"
    )


def _item(items, item_id):
    found = [i for i in items if i.get("Id") == item_id]
    assert len(found) == 1, f"expected one transcript item {item_id}, found {found!r}"
    return found[0]


def _read_by(items, item_id):
    """Participant ids holding a ReadTimestamp on message ``item_id``; empty until it is listed."""
    found = [i for i in items if i.get("Id") == item_id]
    if not found:
        return []
    receipts = found[0].get("MessageMetadata", {}).get("Receipts", [])
    return sorted(r["RecipientParticipantId"] for r in receipts if r.get("ReadTimestamp"))


def _await(ctx, read, done, what):
    left = ctx.time_left()
    end = time.monotonic() + (60.0 if left is None else min(60.0, max(5.0, left - 120.0)))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not seen within 60s; last read {value!r}")
        time.sleep(1)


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
    """The customer's ConnectionToken and ParticipantId on a chat parked in the instance's own queue."""
    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cprr-"),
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
        Name=ctx.unique_name("sim2real-cprr-flow-"),
        Type="CONTACT_FLOW",
        Content=json.dumps(flow),
    )["ContactFlowId"]
    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "Receipt Tester"},
        ChatDurationInMinutes=60,
    )
    conn = cp.create_participant_connection(
        ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
    )
    return conn["ConnectionCredentials"]["ConnectionToken"], chat.get("ParticipantId")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
