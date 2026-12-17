"""chat-contact-returns-only-the-connection-info-it-requested."""
from __future__ import annotations

import datetime
import json
import re
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chat-contact-returns-only-the-connection-info-it-requested"
GROUP = "chat"
SERVICES = ["connect"]

_MISSING = ("ResourceNotFoundException",)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_STAMP = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z"
# Each request names the connection types it asks for, or None to leave the member out.
_ASKS = (
    ("omitted", None),
    ("websocket", ["WEBSOCKET"]),
    ("credentials", ["CONNECTION_CREDENTIALS"]),
    ("both", ["CONNECTION_CREDENTIALS", "WEBSOCKET"]),
)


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


def _stop_chat(connect, iid, cid):
    """StopContact; a chat that already ended answers ContactNotFoundException."""
    try:
        connect.stop_contact(InstanceId=iid, ContactId=cid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ContactNotFoundException", *_MISSING):
            raise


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


def _expiry_after(what, stamp, since):
    """Assert ``stamp`` is an ISO 8601 UTC timestamp later than ``since``."""
    assert isinstance(stamp, str) and re.fullmatch(_STAMP, stamp), (
        f"{what} {stamp!r} is not an ISO 8601 yyyy-MM-ddThh:mm:ss.SSSZ timestamp"
    )
    when = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    assert when > since, f"{what} {stamp!r} is not after the request time {since.isoformat()}"


def _read_chat(connect, iid, cid, budget_s=60.0):
    """DescribeContact for ``cid``, read again while a new chat is not yet readable."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            return connect.describe_contact(InstanceId=iid, ContactId=cid)["Contact"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _MISSING or time.monotonic() > stop:
                raise
        time.sleep(2)


_FLOW = json.dumps({
    "Version": "2019-10-30",
    "StartAction": "hang-up",
    "Actions": [{"Identifier": "hang-up", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}}],
})


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartChatContact returns a websocket URL only for WEBSOCKET, a connection token only for
    CONNECTION_CREDENTIALS, both for both, and neither (nor a StreamingId) when ConnectionTypes and
    ChatStreamingConfiguration are omitted; each request still starts a readable chat contact.
    """
    connect = ctx.client("connect")
    logs = ctx.client("logs")
    alias = ctx.unique_name("sim2real-chat-").lower()[:40]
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

    made = connect.create_contact_flow(
        InstanceId=iid,
        Name="sim2real-chat-flow",
        Type="CONTACT_FLOW",
        Content=_FLOW,
        Tags=label,
    )
    flow = made["ContactFlowId"]
    ctx.on_cleanup(
        _guarded(lambda: connect.delete_contact_flow(InstanceId=iid, ContactFlowId=flow), *_MISSING)
    )
    assert re.fullmatch(_UUID, flow), f"CreateContactFlow ContactFlowId {flow!r} is not a UUID"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:instance/{iid}/contact-flow/{flow}",
        made["ContactFlowArn"],
    ), f"CreateContactFlow ContactFlowArn {made['ContactFlowArn']!r} is not this flow's ARN"

    started = {}
    for name, types in _ASKS:
        request = dict(
            InstanceId=iid,
            ContactFlowId=flow,
            ParticipantDetails={"DisplayName": f"sim2real {name}"},
        )
        if types is not None:
            request["ConnectionTypes"] = types
        asked_at = datetime.datetime.now(datetime.timezone.utc)
        answer = connect.start_chat_contact(**request)
        cid = answer["ContactId"]
        ctx.on_cleanup(lambda c=cid: _stop_chat(connect, iid, c))
        assert re.fullmatch(_UUID, cid), f"{name}: ContactId {cid!r} is not a UUID"
        started[name] = (cid, answer, asked_at)

    for name, types in _ASKS:
        cid, answer, asked_at = started[name]
        wanted = set(types or ())
        token = answer.get("ParticipantToken")
        assert isinstance(token, str) and 1 <= len(token) <= 1000, (
            f"{name}: ParticipantToken of length {len(token or '')!r}, expected 1..1000"
        )
        present = {k for k in ("Websocket", "ConnectionCredentials", "StreamingId") if k in answer}
        expected = {
            k for k, t in (("Websocket", "WEBSOCKET"), ("ConnectionCredentials", "CONNECTION_CREDENTIALS"))
            if t in wanted
        }
        assert present == expected, (
            f"{name}: asked for {sorted(wanted)!r}, response carried {sorted(present)!r}, "
            f"expected {sorted(expected)!r}"
        )
        if "Websocket" in expected:
            ws = answer["Websocket"]
            url = ws.get("Url") or ""
            parts = urllib.parse.urlsplit(url)
            shape = (parts.scheme, bool(parts.hostname), bool(urllib.parse.parse_qs(parts.query)), parts.fragment)
            assert 1 <= len(url) <= 2000 and " " not in url and shape == ("wss", True, True, ""), (
                f"{name}: Websocket Url of length {len(url)} parsed as (scheme, has host, has signed "
                f"query, fragment) {shape!r}, expected ('wss', True, True, '')"
            )
            _expiry_after(f"{name}: Websocket ConnectionExpiry", ws.get("ConnectionExpiry"), asked_at)
        if "ConnectionCredentials" in expected:
            creds = answer["ConnectionCredentials"]
            conn = creds.get("ConnectionToken") or ""
            assert isinstance(conn, str) and 1 <= len(conn) <= 1000, (
                f"{name}: ConnectionToken of length {len(conn)!r}, expected 1..1000"
            )
            _expiry_after(f"{name}: ConnectionCredentials Expiry", creds.get("Expiry"), asked_at)
            assert conn != token, f"{name}: ConnectionToken repeats the ParticipantToken"

    # An independent read: each chat exists as an API-started CHAT contact of this instance.
    for name, _ in _ASKS:
        cid = started[name][0]
        contact = _read_chat(connect, iid, cid)
        got = (contact["Id"] == cid, contact["Channel"], contact["InitiationMethod"])
        assert got == (True, "CHAT", "API"), (
            f"{name}: DescribeContact answered (id match, channel, initiation) {got!r}, "
            "expected (True, 'CHAT', 'API')"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
