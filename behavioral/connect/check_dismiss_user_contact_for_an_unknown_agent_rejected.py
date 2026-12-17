"""dismiss-user-contact-for-an-unknown-agent-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dismiss-user-contact-for-an-unknown-agent-rejected"
GROUP = "agent-state"
SERVICES = ["connect"]

_MISSING = ("ResourceNotFoundException",)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_HOURS = [
    {"Day": d, "StartTime": {"Hours": 6, "Minutes": 30}, "EndTime": {"Hours": 22, "Minutes": 30}}
    for d in ("MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY")
]
_CHAT_FLOW = json.dumps({
    "Version": "2019-10-30",
    "StartAction": "end-chat",
    "Actions": [{"Identifier": "end-chat", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}}],
})


def _guarded(undo, *gone):
    """Cleanup that treats only the given not-found codes as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return go


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected DismissUserContact to be refused, it answered {answer!r}")


def _missing_code(fn):
    """The error code ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a not-found answer, got {sorted(answer)!r}")


def _wait_active(connect, iid, budget_s):
    """Read the instance until it leaves CREATION_IN_PROGRESS; return its terminal status."""
    stop = time.monotonic() + budget_s
    while True:
        status = connect.describe_instance(InstanceId=iid)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"instance still CREATION_IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


def _remove_instance(connect, iid, budget_s=300.0):
    """DeleteInstance and read it until DescribeInstance reports it missing."""
    connect.delete_instance(InstanceId=iid)
    stop = time.monotonic() + budget_s
    while True:
        try:
            connect.describe_instance(InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _MISSING:
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"instance still readable {budget_s:.0f}s after DeleteInstance")
        time.sleep(2)


def _scrub_log_group(logs, name, budget_s=120.0):
    """Delete the instance's flow log group until three reads in a row find none."""
    stop = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} still reappearing after {budget_s:.0f}s")
            time.sleep(2)


def _stop_chat(connect, iid, cid):
    """StopContact; a chat that already ended answers ContactNotFoundException."""
    try:
        connect.stop_contact(InstanceId=iid, ContactId=cid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ContactNotFoundException", *_MISSING):
            raise


def _chat_state(connect, iid, cid, budget_s=60.0):
    """(channel, has an agent, has ended) of the chat, read again while it is not yet readable."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            c = connect.describe_contact(InstanceId=iid, ContactId=cid)["Contact"]
            return c["Channel"], bool(c.get("AgentInfo")), "DisconnectTimestamp" in c
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _MISSING or time.monotonic() > stop:
                raise
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DismissUserContact naming an agent id the instance never issued is refused with
    ResourceNotFoundException, while the same request for the instance's own agent is accepted
    before and after; the chat stays unassigned and open.
    """
    connect = ctx.client("connect")
    logs = ctx.client("logs")
    alias = ctx.unique_name("sim2real-dismiss-").lower()[:40]
    label = {"sim2real": CHECK}

    ctx.on_cleanup(lambda: _scrub_log_group(logs, f"/aws/connect/{alias}"))
    created = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags=label,
    )
    iid = created["Id"]
    ctx.on_cleanup(_guarded(lambda: _remove_instance(connect, iid), *_MISSING))
    assert re.fullmatch(_UUID, iid), f"CreateInstance Id {iid!r} is not a UUID"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:instance/{iid}", created["Arn"]
    ), f"CreateInstance Arn {created['Arn']!r} is not this instance's ARN"
    status = _wait_active(connect, iid, 600.0)
    assert status == "ACTIVE", f"new instance settled in {status!r}, expected 'ACTIVE'"

    hours = connect.create_hours_of_operation(
        InstanceId=iid, Name="sim2real-agent-shift", TimeZone="UTC", Config=_HOURS, Tags=label
    )["HoursOfOperationId"]
    ctx.on_cleanup(
        _guarded(lambda: connect.delete_hours_of_operation(InstanceId=iid, HoursOfOperationId=hours), *_MISSING)
    )
    assert re.fullmatch(_UUID, hours), f"CreateHoursOfOperation HoursOfOperationId {hours!r} is not a UUID"
    qid = connect.create_queue(
        InstanceId=iid, Name="sim2real-agent-chats", HoursOfOperationId=hours, Tags=label
    )["QueueId"]
    ctx.on_cleanup(_guarded(lambda: connect.delete_queue(InstanceId=iid, QueueId=qid), *_MISSING))
    assert re.fullmatch(_UUID, qid), f"CreateQueue QueueId {qid!r} is not a UUID"
    routing = connect.create_routing_profile(
        InstanceId=iid,
        Name="sim2real-chat-agents",
        Description="sim2real chat-only routing",
        DefaultOutboundQueueId=qid,
        MediaConcurrencies=[{"Channel": "CHAT", "Concurrency": 1}],
        QueueConfigs=[
            {"QueueReference": {"QueueId": qid, "Channel": "CHAT"}, "Priority": 1, "Delay": 0}
        ],
        Tags=label,
    )["RoutingProfileId"]
    ctx.on_cleanup(
        _guarded(lambda: connect.delete_routing_profile(InstanceId=iid, RoutingProfileId=routing), *_MISSING)
    )
    assert re.fullmatch(_UUID, routing), f"CreateRoutingProfile RoutingProfileId {routing!r} is not a UUID"
    profile = connect.create_security_profile(
        InstanceId=iid, SecurityProfileName="sim2real-agent-access", Permissions=[], Tags=label
    )["SecurityProfileId"]
    ctx.on_cleanup(
        _guarded(lambda: connect.delete_security_profile(InstanceId=iid, SecurityProfileId=profile), *_MISSING)
    )
    assert re.fullmatch(_UUID, profile), f"CreateSecurityProfile SecurityProfileId {profile!r} is not a UUID"
    user = connect.create_user(
        InstanceId=iid,
        Username=ctx.unique_name("sim2real-agent-").lower()[:40],
        Password=f"Sim2r-{secrets.token_hex(10)}A9",
        IdentityInfo={"FirstName": "Jane", "LastName": "Doe"},
        PhoneConfig={"PhoneType": "SOFT_PHONE", "AutoAccept": False},
        SecurityProfileIds=[profile],
        RoutingProfileId=routing,
        Tags=label,
    )
    uid = user["UserId"]
    ctx.on_cleanup(_guarded(lambda: connect.delete_user(InstanceId=iid, UserId=uid), *_MISSING))
    assert re.fullmatch(r"[0-9a-f-]{36}", uid), f"CreateUser UserId {uid!r} is not a UUID"

    flow = connect.create_contact_flow(
        InstanceId=iid, Name="sim2real-dismiss-flow", Type="CONTACT_FLOW", Content=_CHAT_FLOW, Tags=label
    )["ContactFlowId"]
    ctx.on_cleanup(
        _guarded(lambda: connect.delete_contact_flow(InstanceId=iid, ContactFlowId=flow), *_MISSING)
    )
    assert re.fullmatch(_UUID, flow), f"CreateContactFlow ContactFlowId {flow!r} is not a UUID"
    cid = connect.start_chat_contact(
        InstanceId=iid, ContactFlowId=flow, ParticipantDetails={"DisplayName": "John Doe"}
    )["ContactId"]
    ctx.on_cleanup(lambda: _stop_chat(connect, iid, cid))
    assert re.fullmatch(r"[0-9a-f-]{36}", cid), f"StartChatContact ContactId {cid!r} is not a UUID"

    # Positive controls: the agent and the chat both exist and are readable by id.
    described = connect.describe_user(InstanceId=iid, UserId=uid)["User"]
    assert (described["Id"], described["RoutingProfileId"]) == (uid, routing), (
        f"DescribeUser answered routing profile match {described['RoutingProfileId'] == routing!r}"
    )
    before = _chat_state(connect, iid, cid)
    assert before == ("CHAT", False, False), f"new chat read as (channel, agent, ended) {before!r}"

    # Positive control: the instance's own agent dismissing the chat is accepted with an empty body.
    first = connect.dismiss_user_contact(InstanceId=iid, UserId=uid, ContactId=cid)
    first = {k: v for k, v in first.items() if k != "ResponseMetadata"}
    assert first == {}, f"DismissUserContact for the instance's agent answered {first!r}, expected {{}}"

    # Break one thing: the same request naming an agent id the instance never issued.
    stranger = str(uuid.uuid4())
    got = _refusal(lambda: connect.dismiss_user_contact(InstanceId=iid, UserId=stranger, ContactId=cid))
    assert got == ("ResourceNotFoundException", "User not found"), (
        f"dismissing for an unknown agent id was answered with {got!r}"
    )

    # Effect absent: no such agent appears, and the chat is neither assigned nor ended.
    absent = _missing_code(lambda: connect.describe_user(InstanceId=iid, UserId=stranger))
    assert absent == "ResourceNotFoundException", f"DescribeUser for the unknown agent id answered {absent!r}"
    after = _chat_state(connect, iid, cid)
    assert after == before, f"after the refusal the chat read as (channel, agent, ended) {after!r}"

    # Restore: the identical request with the real agent id is accepted again.
    again = connect.dismiss_user_contact(InstanceId=iid, UserId=uid, ContactId=cid)
    again = {k: v for k, v in again.items() if k != "ResponseMetadata"}
    assert again == {}, f"DismissUserContact for the real agent after the refusal answered {again!r}"
    still = connect.describe_user(InstanceId=iid, UserId=uid)["User"]
    assert (still["Id"], still["RoutingProfileId"]) == (uid, routing), (
        "the agent no longer reads back with its id and routing profile after the dismissals"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
