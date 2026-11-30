"""send-event-unsupported-content-type-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-event-unsupported-content-type-rejected"
GROUP = "events"
SERVICES = ["connectparticipant"]

_EVENT = "application/vnd.amazonaws.connect.event."
_SUPPORTED = ",".join(
    _EVENT + kind for kind in ("typing", "connection.acknowledged", "message.read", "message.delivered")
)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendEvent refuses an event ContentType outside the supported set with ValidationException naming
    the supported values and records nothing, while a typing event and a later read receipt are accepted
    and the receipt is recorded on the message it reads.
    """
    chat = _open_chat(ctx)
    cp, token = chat["cp"], chat["token"]
    message = cp.send_message(ConnectionToken=token, ContentType="text/plain", Content="Is my parcel shipped?")
    assert _UUID.fullmatch(message.get("Id") or ""), f"SendMessage should answer a UUID item Id, got {message!r}"
    names_message = json.dumps({"messageId": message["Id"]})

    typing = cp.send_event(ConnectionToken=token, ContentType=_EVENT + "typing")
    assert _UUID.fullmatch(typing.get("Id") or ""), f"a typing event should be accepted with a UUID item Id, got {typing!r}"
    assert typing["Id"] != message["Id"], f"the typing event should get its own Id, not the message's, got {typing!r}"

    bogus = _EVENT + "customer.waved"
    refused = _refusal(lambda: cp.send_event(ConnectionToken=token, ContentType=bogus, Content=names_message))
    assert refused == (
        "ValidationException",
        f"Unsupported value for field: [ContentType] specified, supported value(s) [{_SUPPORTED}]",
    ), f"an unsupported event ContentType should be refused naming the supported ones, got {refused!r}"

    # Control: an accepted event sent after the refusal, naming the same message, is recorded on it.
    receipt = cp.send_event(ConnectionToken=token, ContentType=_EVENT + "message.read", Content=names_message)
    assert receipt.get("Id") == message["Id"], (
        f"a read receipt should be accepted answering the Id of the message it reads, {message['Id']!r}, got {receipt!r}"
    )

    def read_receipts():
        items = _transcript(cp, token)
        target = [i for i in items if i.get("Id") == message["Id"]]
        receipts = target[0].get("MessageMetadata", {}).get("Receipts", []) if target else []
        return items, [r for r in receipts if r.get("ReadTimestamp")]

    items, read = _poll(read_receipts, lambda got: got[1], "the read receipt on the customer's message")
    assert len(read) == 1, f"one read receipt should be recorded on the message, got {read!r}"
    kinds = [i.get("ContentType") for i in items]
    assert bogus not in kinds, f"the refused event must not be recorded, transcript content types {kinds!r}"
    events = [k for k in kinds if (k or "").startswith(_EVENT)]
    assert events == [], f"neither the refused event nor the accepted ones should be listed as items, got {kinds!r}"
    assert typing["Id"] not in [i.get("Id") for i in items], f"the typing event should not persist as an item, got {items!r}"


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_INSTANCE_GONE_S = 240.0


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an accepted call raises, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return _code(exc), exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call was accepted: {answer!r}")


def _wait_status(connect, instance_id: str) -> str:
    """Poll DescribeInstance until the instance leaves CREATION_IN_PROGRESS."""
    deadline = time.monotonic() + 300
    while True:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {status!r} after 300 s")
        time.sleep(2)


def _drop_instance(connect, instance_id: str) -> None:
    """Delete the instance and wait until DescribeInstance no longer finds it."""
    try:
        connect.delete_instance(InstanceId=instance_id)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _INSTANCE_GONE_S
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still present {_INSTANCE_GONE_S:.0f} s after DeleteInstance")
        time.sleep(2)


def _routing_flow(queue_arn: str) -> str:
    """A flow that greets the customer and parks the chat in a queue, so it stays open."""
    actions = [
        ("hello", "MessageParticipant", {"Text": "Thanks for reaching out."}, "pick", []),
        ("pick", "UpdateContactTargetQueue", {"QueueId": queue_arn}, "park", ["NoMatchingError"]),
        ("park", "TransferContactToQueue", {}, "bye", ["QueueAtCapacity", "NoMatchingError"]),
    ]
    blocks = [
        {
            "Identifier": ident,
            "Type": kind,
            "Parameters": params,
            "Transitions": {
                "NextAction": nxt,
                "Errors": [{"NextAction": "bye", "ErrorType": e} for e in errors or ["NoMatchingError"]],
            },
        }
        for ident, kind, params, nxt, errors in actions
    ]
    blocks.append({"Identifier": "bye", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}})
    return json.dumps({"Version": "2019-10-30", "StartAction": "hello", "Actions": blocks})


def _open_chat(ctx) -> dict:
    """A fresh instance, a routing flow that parks the chat in a queue, and a connected customer."""
    connect = ctx.client("connect")
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cpx-").lower()[:40],
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda i=instance_id: _drop_instance(connect, i))
    status = _wait_status(connect, instance_id)
    assert status == "ACTIVE", f"new instance ended {status!r}, not ACTIVE"

    queues = [
        q
        for page in connect.get_paginator("list_queues").paginate(InstanceId=instance_id, QueueTypes=["STANDARD"])
        for q in page["QueueSummaryList"]
    ]
    basic = [q["Arn"] for q in queues if q.get("Name") == "BasicQueue"]
    assert len(basic) == 1, f"a new instance should hold one BasicQueue, got {[q.get('Name') for q in queues]!r}"
    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-cpx-flow-"),
        Type="CONTACT_FLOW",
        Content=_routing_flow(basic[0]),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]

    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "sim2real-shopper"},
        ChatDurationInMinutes=60,
    )
    cp = ctx.client("connectparticipant")
    creds = cp.create_participant_connection(
        ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
    )["ConnectionCredentials"]
    return {"connect": connect, "cp": cp, "instance_id": instance_id, "token": creds["ConnectionToken"]}


def _transcript(cp, token: str) -> list:
    """Every transcript item, oldest first, following NextToken to the end."""
    items, kwargs = [], {"ConnectionToken": token, "SortOrder": "ASCENDING", "MaxResults": 100}
    while True:
        page = cp.get_transcript(**kwargs)
        items += page["Transcript"]
        if not page.get("NextToken"):
            return items
        kwargs["NextToken"] = page["NextToken"]


def _poll(read, done, what: str, budget_s: float = 90.0):
    """read() until done(value); raises naming ``what`` and the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
