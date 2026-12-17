"""task-references-transfer-and-chat-attribute-merge."""

from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-references-transfer-and-chat-attribute-merge"
GROUP = "contacts"
SERVICES = ["connect"]

_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_GONE = "ResourceNotFoundException"
_TICKET = "https://example.com/tickets/4417"
_SUMMARY = "Replacement card requested after a failed delivery"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _seconds(ctx, floor_s: float, keep_s: float) -> float:
    """How long a wait may run: the time left less ``keep_s``, never under ``floor_s``."""
    left = ctx.time_left()
    return floor_s * 3 if left is None else max(floor_s, left - keep_s)


def _until(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; 1 s between reads, raising with the last value on timeout."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1)


def _refused(call) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error ``call`` raises; a success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", ""), exc.response["ResponseMetadata"][
            "HTTPStatusCode"
        ]
    raise AssertionError(f"expected a refusal for an unknown contact, got {result!r}")


def _drop_instance(ctx, connect, instance_id: str) -> None:
    """Delete the instance and read until DescribeInstance no longer finds it."""
    try:
        connect.delete_instance(InstanceId=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    stop = time.monotonic() + _seconds(ctx, 10.0, 5.0)
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("the deleted instance still reads back")
        time.sleep(2)


def _queue_flow(queue_arn: str | None) -> str:
    """Flow content that parks the contact in a queue: ``queue_arn`` first, if given."""
    to_queue = {
        "Identifier": "park",
        "Type": "TransferContactToQueue",
        "Parameters": {},
        "Transitions": {
            "NextAction": "hangup",
            "Errors": [
                {"NextAction": "hangup", "ErrorType": "QueueAtCapacity"},
                {"NextAction": "hangup", "ErrorType": "NoMatchingError"},
            ],
        },
    }
    hangup = {"Identifier": "hangup", "Type": "DisconnectParticipant", "Parameters": {},
              "Transitions": {}}
    actions = [to_queue, hangup]
    start = "park"
    if queue_arn:
        actions.insert(0, {
            "Identifier": "target",
            "Type": "UpdateContactTargetQueue",
            "Parameters": {"QueueId": queue_arn},
            "Transitions": {
                "NextAction": "park",
                "Errors": [{"NextAction": "hangup", "ErrorType": "NoMatchingError"}],
            },
        })
        start = "target"
    return json.dumps({"Version": "2019-10-30", "StartAction": start, "Actions": actions})


def _stop(connect, instance_id: str, contact_id: str):
    return _teardown(
        lambda: connect.stop_contact(InstanceId=instance_id, ContactId=contact_id),
        "ContactNotFoundException",
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateContactAttributes merges into a chat's attributes; a task's URL and STRING
    references list by type, TransferContact to another queue mints a contact that the original
    lists as associated, and an unknown contact id is refused as not found.
    """
    connect = ctx.client("connect")

    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-ctr-"),
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    instance_id = made["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _drop_instance(ctx, connect, iid))
    assert re.fullmatch(_ID, instance_id), f"CreateInstance Id has shape {instance_id!r}"
    status = _until(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s in ("ACTIVE", "CREATION_FAILED"),
        "a terminal instance status",
        _seconds(ctx, 120.0, 180.0),
    )
    assert status == "ACTIVE", f"instance settled in {status!r}, expected ACTIVE"

    hours_id = connect.create_hours_of_operation(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-hrs-"),
        TimeZone="UTC",
        Config=[
            {"Day": day, "StartTime": {"Hours": 0, "Minutes": 0},
             "EndTime": {"Hours": 23, "Minutes": 59}}
            for day in ("MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY",
                        "SUNDAY")
        ],
        Tags={"sim2real": CHECK},
    )["HoursOfOperationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: connect.delete_hours_of_operation(
                InstanceId=instance_id, HoursOfOperationId=hours_id
            ),
            _GONE,
        )
    )
    assert re.fullmatch(_ID, hours_id), f"HoursOfOperationId has shape {hours_id!r}"

    queues = {}
    for role in ("intake", "escalation"):
        q = connect.create_queue(
            InstanceId=instance_id,
            Name=ctx.unique_name(f"sim2real-{role}-"),
            HoursOfOperationId=hours_id,
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(
            _teardown(
                lambda q_id=q["QueueId"]: connect.delete_queue(InstanceId=instance_id, QueueId=q_id),
                _GONE,
            )
        )
        assert re.fullmatch(_ID, q["QueueId"]), f"QueueId has shape {q['QueueId']!r}"
        queues[role] = q

    flows = {}
    for role, queue_arn in (("intake", queues["intake"]["QueueArn"]), ("onward", None)):
        f = connect.create_contact_flow(
            InstanceId=instance_id,
            Name=ctx.unique_name(f"sim2real-{role}-flow-"),
            Type="CONTACT_FLOW",
            Content=_queue_flow(queue_arn),
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(
            _teardown(
                lambda f_id=f["ContactFlowId"]: connect.delete_contact_flow(
                    InstanceId=instance_id, ContactFlowId=f_id
                ),
                _GONE,
            )
        )
        assert re.fullmatch(_ID, f["ContactFlowId"]), f"ContactFlowId has shape {f['ContactFlowId']!r}"
        flows[role] = f["ContactFlowId"]

    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flows["intake"],
        ParticipantDetails={"DisplayName": "Jane Doe"},
        Attributes={"tier": "gold", "lang": "en"},
        ClientToken=str(uuid.uuid4()),
    )
    chat_id = chat["ContactId"]
    ctx.on_cleanup(_stop(connect, instance_id, chat_id))
    assert re.fullmatch(_ID, chat_id), f"StartChatContact ContactId has shape {chat_id!r}"

    updated = connect.update_contact_attributes(
        InstanceId=instance_id,
        InitialContactId=chat_id,
        Attributes={"lang": "fr", "case": "A-17"},
    )
    assert updated["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"UpdateContactAttributes answered {updated['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    merged = {"tier": "gold", "lang": "fr", "case": "A-17"}
    attrs = _until(
        lambda: connect.get_contact_attributes(
            InstanceId=instance_id, InitialContactId=chat_id
        )["Attributes"],
        lambda a: a.get("case") == "A-17",
        "the updated chat attributes",
        _seconds(ctx, 30.0, 150.0),
    )
    assert attrs == merged, f"GetContactAttributes returned {attrs!r}, expected {merged!r}"

    task_id = connect.start_task_contact(
        InstanceId=instance_id,
        ContactFlowId=flows["intake"],
        Name="Card replacement follow-up",
        References={
            "ticket": {"Type": "URL", "Value": _TICKET},
            "summary": {"Type": "STRING", "Value": _SUMMARY},
        },
        ClientToken=str(uuid.uuid4()),
    )["ContactId"]
    ctx.on_cleanup(_stop(connect, instance_id, task_id))
    assert re.fullmatch(_ID, task_id), f"StartTaskContact ContactId has shape {task_id!r}"

    def _refs(kind: str) -> list:
        out, token = [], None
        while True:
            kw = {"NextToken": token} if token else {}
            page = connect.list_contact_references(
                InstanceId=instance_id, ContactId=task_id, ReferenceTypes=[kind], **kw
            )
            out += page["ReferenceSummaryList"]
            token = page.get("NextToken")
            if not token:
                return out

    url_refs = _until(lambda: _refs("URL"), bool, "the task's URL reference", _seconds(ctx, 30.0, 140.0))
    assert url_refs == [{"Url": {"Name": "ticket", "Value": _TICKET}}], (
        f"URL references listed as {url_refs!r}"
    )
    str_refs = _refs("STRING")
    assert str_refs == [{"String": {"Name": "summary", "Value": _SUMMARY}}], (
        f"STRING references listed as {str_refs!r}"
    )

    intake_id = queues["intake"]["QueueId"]
    parked = _until(
        lambda: connect.describe_contact(InstanceId=instance_id, ContactId=task_id)["Contact"],
        lambda c: c.get("QueueInfo", {}).get("Id") == intake_id or c.get("DisconnectTimestamp"),
        "the task waiting in the intake queue",
        _seconds(ctx, 30.0, 130.0),
    )
    assert "DisconnectTimestamp" not in parked, f"the task ended before transfer: {parked!r}"
    assert parked["Channel"] == "TASK", f"the task contact has channel {parked['Channel']!r}"

    escalation_id = queues["escalation"]["QueueId"]
    moved = connect.transfer_contact(
        InstanceId=instance_id,
        ContactId=task_id,
        QueueId=escalation_id,
        ContactFlowId=flows["onward"],
        ClientToken=str(uuid.uuid4()),
    )
    new_id = moved["ContactId"]
    ctx.on_cleanup(_stop(connect, instance_id, new_id))
    assert re.fullmatch(_ID, new_id), f"TransferContact ContactId has shape {new_id!r}"
    assert new_id != task_id, "TransferContact returned the original contact id"
    arn = rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:instance/{instance_id}/contact/{new_id}"
    assert re.fullmatch(arn, moved["ContactArn"]), f"ContactArn has shape {moved['ContactArn']!r}"

    successor = _until(
        lambda: connect.describe_contact(InstanceId=instance_id, ContactId=new_id)["Contact"],
        lambda c: c.get("QueueInfo", {}).get("Id") == escalation_id,
        "the transferred contact in the escalation queue",
        _seconds(ctx, 30.0, 110.0),
    )
    assert successor["PreviousContactId"] == task_id, (
        "the transferred contact does not name the task as its previous contact"
    )
    assert successor["InitiationMethod"] == "TRANSFER", (
        f"the transferred contact was initiated by {successor['InitiationMethod']!r}"
    )

    def _associated() -> set:
        ids, token = set(), None
        while True:
            kw = {"NextToken": token} if token else {}
            page = connect.list_associated_contacts(InstanceId=instance_id, ContactId=task_id, **kw)
            ids |= {c["ContactId"] for c in page["ContactSummaryList"]}
            token = page.get("NextToken")
            if not token:
                return ids

    related = _until(_associated, lambda ids: new_id in ids, "the transferred contact as associated",
                     _seconds(ctx, 30.0, 90.0))
    assert task_id in related, "ListAssociatedContacts omits the original contact itself"
    assert chat_id not in related, "ListAssociatedContacts lists the unrelated chat contact"

    unknown = str(uuid.uuid4())
    answers = {
        "describe": _refused(lambda: connect.describe_contact(InstanceId=instance_id, ContactId=unknown)),
        "attributes": _refused(
            lambda: connect.get_contact_attributes(InstanceId=instance_id, InitialContactId=unknown)
        ),
        "references": _refused(
            lambda: connect.list_contact_references(
                InstanceId=instance_id, ContactId=unknown, ReferenceTypes=["URL"]
            )
        ),
        "associated": _refused(
            lambda: connect.list_associated_contacts(InstanceId=instance_id, ContactId=unknown)
        ),
    }
    for op, got in answers.items():
        assert got == ("ResourceNotFoundException", "Resource not found", 404), (
            f"{op} on a contact id never issued answered {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
