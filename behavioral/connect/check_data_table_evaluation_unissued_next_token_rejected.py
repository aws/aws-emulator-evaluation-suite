"""data-table-evaluation-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-table-evaluation-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["connect"]

_ABSENT = ("ResourceNotFoundException",)
_PRIMARY = "badge"
_FIELD = "label"
_CURSOR = b"sim2real page cursor that was never handed out"
_INSTANCE_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_TABLE_ID = re.compile(r"[A-Za-z0-9-]{1,256}")


def _quiet_not_found(undo, *gone: str):
    """Run ``undo``; the resource's own not-found codes count as done and anything else raises."""

    def run_quiet() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_quiet


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; returning normally fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a NextToken the table never issued was accepted: {answer!r}")


def _settle(connect, instance_id, budget_s):
    """Status of the instance once it is no longer CREATION_IN_PROGRESS."""
    until = time.monotonic() + budget_s
    while True:
        now = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if now != "CREATION_IN_PROGRESS":
            return now
        if time.monotonic() > until:
            raise AssertionError(f"instance remained {now!r} for {budget_s:.0f}s")
        time.sleep(2)


def _drop(connect, instance_id, budget_s=420.0):
    """Delete the instance and read it until it answers not-found."""
    connect.delete_instance(InstanceId=instance_id)
    until = time.monotonic() + budget_s
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _ABSENT:
                return
            raise
        if time.monotonic() > until:
            raise AssertionError(f"instance still described {budget_s:.0f}s after DeleteInstance")
        time.sleep(2)


def _clear_log_group(logs, name, budget_s=150.0):
    """Delete ``name`` until it stays unlisted for three reads running."""
    until = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        seen = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in seen):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > until:
                raise AssertionError(f"log group {name!r} kept coming back for {budget_s:.0f}s")
            time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """EvaluateDataTableValues refuses a NextToken it never issued with ValidationException,
    while the first page and the token it really issued keep evaluating before and after.
    """
    connect = ctx.client("connect")
    logs = ctx.client("logs")
    alias = ctx.unique_name("sim2real-dttk-")[:40].lower()

    # The instance creates its own log group; reaped after the instance is deleted.
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/connect/{alias}"))
    created = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    iid = created["Id"]
    ctx.on_cleanup(_quiet_not_found(lambda: _drop(connect, iid), *_ABSENT))
    assert isinstance(iid, str) and _INSTANCE_ID.fullmatch(iid), f"CreateInstance returned Id {iid!r}"
    scope = f"arn:[^:]+:connect:{re.escape(ctx.region)}:{re.escape(ctx.account)}:instance/{iid}"
    assert re.fullmatch(scope, created["Arn"]), f"CreateInstance returned Arn {created['Arn']!r}"
    final = _settle(connect, iid, 600.0)
    assert final == "ACTIVE", f"instance reached {final!r}, expected 'ACTIVE'"

    dt = connect.create_data_table(
        InstanceId=iid,
        Name=ctx.unique_name("sim2real-badges-"),
        TimeZone="UTC",
        ValueLockLevel="NONE",
        Status="PUBLISHED",
        Tags={"sim2real": CHECK},
    )
    tid = dt["Id"]
    ctx.on_cleanup(
        _quiet_not_found(lambda: connect.delete_data_table(InstanceId=iid, DataTableId=tid), *_ABSENT)
    )
    assert isinstance(tid, str) and _TABLE_ID.fullmatch(tid), f"data table id {tid!r}"
    assert re.fullmatch(f"{scope}/data-table/{tid}", dt["Arn"]), f"data table ARN {dt['Arn']!r}"
    connect.create_data_table_attribute(
        InstanceId=iid, DataTableId=tid, Name=_PRIMARY, ValueType="TEXT", Primary=True
    )
    connect.create_data_table_attribute(InstanceId=iid, DataTableId=tid, Name=_FIELD, ValueType="TEXT")

    labels = {"north": "gate one", "south": "gate two", "east": "gate three"}
    put = connect.batch_create_data_table_value(
        InstanceId=iid,
        DataTableId=tid,
        Values=[
            {"PrimaryValues": [{"AttributeName": _PRIMARY, "Value": k}], "AttributeName": _FIELD, "Value": v}
            for k, v in labels.items()
        ],
    )
    assert put["Failed"] == [], f"values that failed to create: {put['Failed']!r}"

    ask = {
        "InstanceId": iid,
        "DataTableId": tid,
        "Values": [
            {"PrimaryValues": [{"AttributeName": _PRIMARY, "Value": k}], "AttributeNames": [_FIELD]}
            for k in labels
        ],
        "MaxResults": 1,
    }

    # A first page holding one found value and a token for the rest; written values may lag.
    until = time.monotonic() + 120.0
    while True:
        first = connect.evaluate_data_table_values(**ask)
        if first["Values"] and first["Values"][0]["Found"] and first.get("NextToken"):
            break
        if time.monotonic() > until:
            raise AssertionError(f"no first page with a found value and a token in 120s: {first!r}")
        time.sleep(2)
    issued = first["NextToken"]
    assert isinstance(issued, str) and issued, f"issued NextToken {issued!r}"
    follow = connect.evaluate_data_table_values(**ask, NextToken=issued)
    assert len(follow["Values"]) == 1, f"the issued token's page held {follow['Values']!r}"

    forged = base64.b64encode(_CURSOR).decode()
    # The token's leading two bytes are read as the schema number its payload claims.
    expected = (
        "ValidationException",
        "Pagination token exception in operation 'EvaluateDataTableValues': invalid payload"
        f" wrapping schema {int.from_bytes(_CURSOR[:2], 'big')}",
    )
    got = _refused(lambda: connect.evaluate_data_table_values(**ask, NextToken=forged))
    assert got == expected, f"an unissued NextToken was answered with {got!r}, expected {expected!r}"

    # The refusal changed nothing: the first page and the issued token still evaluate.
    again = connect.evaluate_data_table_values(**ask)
    assert again["Values"] == first["Values"], (
        f"first page after the refusal {again['Values']!r} differs from {first['Values']!r}"
    )
    resumed = connect.evaluate_data_table_values(**ask, NextToken=issued)
    assert resumed["Values"] == follow["Values"], (
        f"the issued token after the refusal returned {resumed['Values']!r}, before {follow['Values']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
