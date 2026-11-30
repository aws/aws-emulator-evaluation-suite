"""get-transcript-malformed-paging-inputs-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-transcript-malformed-paging-inputs-rejected"
GROUP = "transcript"
SERVICES = ["connectparticipant"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetTranscript refuses a NextToken it never issued and a StartPosition naming both an item Id and
    MostRecent with ValidationException, while its own token and each single start position page the
    customer's messages, and the transcript is unchanged by the refusals.
    """
    chat = _open_chat(ctx)
    cp, token = chat["cp"], chat["token"]
    sent = [f"order question {n} {uuid.uuid4().hex[:8]}" for n in range(3)]
    ids = [cp.send_message(ConnectionToken=token, ContentType="text/plain", Content=text).get("Id") for text in sent]
    assert all(_UUID.fullmatch(i or "") for i in ids), f"each SendMessage should answer a UUID item Id, got {ids!r}"
    assert len(set(ids)) == 3, f"three messages should get three distinct Ids, got {ids!r}"

    def mine(items):
        return [i["Content"] for i in items if i.get("Type") == "MESSAGE" and i.get("ParticipantRole") == "CUSTOMER"]

    full = _poll(lambda: mine(_transcript(cp, token)), lambda got: len(got) >= 3, "all three messages listed")
    assert full == sent, f"the transcript should list the three messages in send order, got {full!r}"

    # Positive control: a token GetTranscript issued itself pages on. With no StartPosition the scan
    # starts at the most recent item and runs backward, so one-item pages arrive newest first.
    first = cp.get_transcript(ConnectionToken=token, SortOrder="ASCENDING", MaxResults=1)
    issued = first.get("NextToken")
    assert issued, f"a one-item page of a longer transcript should carry a NextToken, got {first!r}"
    seen = mine(first["Transcript"])
    nxt = issued
    while nxt:
        page = cp.get_transcript(ConnectionToken=token, SortOrder="ASCENDING", MaxResults=1, NextToken=nxt)
        seen += mine(page["Transcript"])
        nxt = page.get("NextToken")
    assert seen == sent[::-1], f"one-item pages should visit every message once, newest first, got {seen!r}"

    forged = _refusal(
        lambda: cp.get_transcript(ConnectionToken=token, SortOrder="ASCENDING", MaxResults=1, NextToken="forged-page-token")
    )
    assert forged == ("ValidationException", _INVALID_PARAMS), (
        f"a NextToken GetTranscript never issued should be refused, got {forged!r}"
    )

    # Each start position alone is accepted; naming two of them in one StartPosition is refused.
    by_id = mine(
        cp.get_transcript(
            ConnectionToken=token, StartPosition={"Id": ids[1]}, ScanDirection="FORWARD", SortOrder="ASCENDING"
        )["Transcript"]
    )
    assert by_id == sent[1:], f"a forward scan from the second message should list it and the third, got {by_id!r}"
    latest = mine(
        cp.get_transcript(
            ConnectionToken=token, StartPosition={"MostRecent": 1}, SortOrder="ASCENDING", MaxResults=1
        )["Transcript"]
    )
    assert latest == sent[2:], f"a one-item read from the most recent item should be the last message, got {latest!r}"
    both = _refusal(
        lambda: cp.get_transcript(ConnectionToken=token, StartPosition={"Id": ids[1], "MostRecent": 1})
    )
    assert both == ("ValidationException", _INVALID_PARAMS), (
        f"a StartPosition naming both an Id and MostRecent should be refused, got {both!r}"
    )

    after = mine(_transcript(cp, token))
    assert after == sent, f"refused reads must leave the transcript as it was, got {after!r}"


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_INVALID_PARAMS = "Specified request parameter(s) are invalid."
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
