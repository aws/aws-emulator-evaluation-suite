"""queue-quick-connects-and-user-security-profiles-read-back."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-quick-connects-and-user-security-profiles-read-back"
GROUP = "routing-and-users"
SERVICES = ["connect"]

_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_LINE = "+15035550143"
_GONE = "ResourceNotFoundException"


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


def _all(connect, op: str, key: str, **kw) -> list:
    out: list = []
    for page in connect.get_paginator(op).paginate(**kw):
        out += page[key]
    return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A quick connect associated with a queue lists under that queue and finds by exact name;
    a new user lists and finds by username, and replacing its security profiles shows in
    DescribeUser while ListSecurityProfiles still lists both profiles.
    """
    connect = ctx.client("connect")

    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-qqu-"),
        InboundCallsEnabled=False,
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
        _seconds(ctx, 120.0, 150.0),
    )
    assert status == "ACTIVE", f"instance settled in {status!r}, expected ACTIVE"

    hours = connect.create_hours_of_operation(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-hrs-"),
        TimeZone="UTC",
        Config=[
            {
                "Day": "TUESDAY",
                "StartTime": {"Hours": 8, "Minutes": 30},
                "EndTime": {"Hours": 16, "Minutes": 0},
            }
        ],
        Tags={"sim2real": CHECK},
    )
    hours_id = hours["HoursOfOperationId"]
    ctx.on_cleanup(
        _teardown(
            lambda h=hours_id: connect.delete_hours_of_operation(
                InstanceId=instance_id, HoursOfOperationId=h
            ),
            _GONE,
        )
    )
    assert re.fullmatch(_ID, hours_id), f"HoursOfOperationId has shape {hours_id!r}"

    queue = connect.create_queue(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-que-"),
        HoursOfOperationId=hours_id,
        Tags={"sim2real": CHECK},
    )
    queue_id = queue["QueueId"]
    ctx.on_cleanup(
        _teardown(lambda q=queue_id: connect.delete_queue(InstanceId=instance_id, QueueId=q), _GONE)
    )
    assert re.fullmatch(_ID, queue_id), f"QueueId has shape {queue_id!r}"

    qc_name = ctx.unique_name("sim2real-qcn-")
    qc = connect.create_quick_connect(
        InstanceId=instance_id,
        Name=qc_name,
        QuickConnectConfig={"QuickConnectType": "PHONE_NUMBER", "PhoneConfig": {"PhoneNumber": _LINE}},
        Tags={"sim2real": CHECK},
    )
    qc_id = qc["QuickConnectId"]
    ctx.on_cleanup(
        _teardown(
            lambda q=qc_id: connect.delete_quick_connect(InstanceId=instance_id, QuickConnectId=q),
            _GONE,
        )
    )
    assert re.fullmatch(_ID, qc_id), f"QuickConnectId has shape {qc_id!r}"

    before = _all(
        connect, "list_queue_quick_connects", "QuickConnectSummaryList",
        InstanceId=instance_id, QueueId=queue_id,
    )
    assert before == [], f"a new queue already lists quick connects: {before!r}"

    connect.associate_queue_quick_connects(
        InstanceId=instance_id, QueueId=queue_id, QuickConnectIds=[qc_id]
    )
    listed = _until(
        lambda: _all(
            connect, "list_queue_quick_connects", "QuickConnectSummaryList",
            InstanceId=instance_id, QueueId=queue_id,
        ),
        lambda rows: len(rows) > 0,
        "the associated quick connect under its queue",
        _seconds(ctx, 30.0, 120.0),
    )
    got = [(r["Id"], r["Name"], r["QuickConnectType"]) for r in listed]
    assert got == [(qc_id, qc_name, "PHONE_NUMBER")], (
        f"ListQueueQuickConnects gave {got!r}, expected only the associated PHONE_NUMBER one"
    )

    found = _until(
        lambda: connect.search_quick_connects(
            InstanceId=instance_id,
            SearchCriteria={
                "StringCondition": {"FieldName": "name", "Value": qc_name, "ComparisonType": "EXACT"}
            },
        )["QuickConnects"],
        lambda rows: len(rows) > 0,
        "the quick connect in an exact-name search",
        _seconds(ctx, 30.0, 110.0),
    )
    assert [r["QuickConnectId"] for r in found] == [qc_id], (
        f"exact-name SearchQuickConnects returned ids {[r.get('QuickConnectId') for r in found]!r}"
    )
    phone = found[0]["QuickConnectConfig"]["PhoneConfig"]["PhoneNumber"]
    assert phone == _LINE, f"the found quick connect dials {phone!r}, expected {_LINE!r}"

    profiles = []
    for _ in range(2):
        sp = connect.create_security_profile(
            InstanceId=instance_id,
            SecurityProfileName=ctx.unique_name("sim2real-spr-"),
            Permissions=["BasicAgentAccess"],
            Tags={"sim2real": CHECK},
        )
        sp_id = sp["SecurityProfileId"]
        ctx.on_cleanup(
            _teardown(
                lambda s=sp_id: connect.delete_security_profile(
                    InstanceId=instance_id, SecurityProfileId=s
                ),
                _GONE,
            )
        )
        assert re.fullmatch(_ID, sp_id), f"SecurityProfileId has shape {sp_id!r}"
        profiles.append(sp_id)
    first_sp, second_sp = profiles

    routing = connect.create_routing_profile(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-rpr-"),
        Description="Voice agents on the check queue",
        DefaultOutboundQueueId=queue_id,
        MediaConcurrencies=[{"Channel": "VOICE", "Concurrency": 1}],
        Tags={"sim2real": CHECK},
    )
    routing_id = routing["RoutingProfileId"]
    ctx.on_cleanup(
        _teardown(
            lambda r=routing_id: connect.delete_routing_profile(
                InstanceId=instance_id, RoutingProfileId=r
            ),
            _GONE,
        )
    )
    assert re.fullmatch(_ID, routing_id), f"RoutingProfileId has shape {routing_id!r}"

    username = ctx.unique_name("sim2real-agent-")
    user = connect.create_user(
        InstanceId=instance_id,
        Username=username,
        Password="Tq7-harbour-Lamp",
        IdentityInfo={"FirstName": "Mary", "LastName": "Major"},
        PhoneConfig={"PhoneType": "SOFT_PHONE"},
        SecurityProfileIds=[first_sp],
        RoutingProfileId=routing_id,
        Tags={"sim2real": CHECK},
    )
    user_id = user["UserId"]
    ctx.on_cleanup(
        _teardown(lambda u=user_id: connect.delete_user(InstanceId=instance_id, UserId=u), _GONE)
    )
    assert re.fullmatch(_ID, user_id), f"UserId has shape {user_id!r}"

    users = _until(
        lambda: {
            u["Id"]: u["Username"]
            for u in _all(connect, "list_users", "UserSummaryList", InstanceId=instance_id)
        },
        lambda m: user_id in m,
        "the new user in ListUsers",
        _seconds(ctx, 30.0, 90.0),
    )
    assert users[user_id] == username, f"ListUsers names the user {users[user_id]!r}"

    hits = _until(
        lambda: connect.search_users(
            InstanceId=instance_id,
            SearchCriteria={
                "StringCondition": {
                    "FieldName": "Username", "Value": username, "ComparisonType": "EXACT"
                }
            },
        )["Users"],
        lambda rows: len(rows) > 0,
        "the new user in a username search",
        _seconds(ctx, 30.0, 80.0),
    )
    assert [(h["Id"], h["Username"]) for h in hits] == [(user_id, username)], (
        f"username SearchUsers returned {[(h.get('Id'), h.get('Username')) for h in hits]!r}"
    )
    assert hits[0]["SecurityProfileIds"] == [first_sp], (
        f"the search hit carries security profiles {hits[0].get('SecurityProfileIds')!r}"
    )

    connect.update_user_security_profiles(
        InstanceId=instance_id, UserId=user_id, SecurityProfileIds=[second_sp]
    )
    described = _until(
        lambda: connect.describe_user(InstanceId=instance_id, UserId=user_id)["User"],
        lambda u: u["SecurityProfileIds"] != [first_sp],
        "the replaced security profiles in DescribeUser",
        _seconds(ctx, 30.0, 60.0),
    )
    assert described["SecurityProfileIds"] == [second_sp], (
        f"DescribeUser lists security profiles {described['SecurityProfileIds']!r} after the update"
    )
    assert described["RoutingProfileId"] == routing_id, (
        "the security-profile update changed the user's routing profile"
    )

    listed_sp = {
        s["Id"]
        for s in _all(
            connect, "list_security_profiles", "SecurityProfileSummaryList", InstanceId=instance_id
        )
    }
    assert {first_sp, second_sp} <= listed_sp, (
        f"ListSecurityProfiles lacks {sorted({first_sp, second_sp} - listed_sp)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
