"""performance-monitor-top-paths-query-runs-to-results."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "performance-monitor-top-paths-query-runs-to-results"
GROUP = "performance-monitor"
SERVICES = ["networkflowmonitor"]

# The first monitor in a Region with no scope stays PENDING for minutes; no wait outlasts this.
_ACTIVE_WAIT_S = 900.0

# A query id here is an opaque, unpadded URL-safe base64 token.
_QUERY_ID = re.compile(r"[A-Za-z0-9_-]{200,2048}")
_MONITOR_ARN = re.compile(r"arn:aws[a-z-]*:networkflowmonitor:[a-z0-9-]+:\d{12}:performancemonitor/[A-Za-z0-9_.-]+")


def _left(ctx, default: float = 900.0) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _wait_for(ctx, read, done, what: str, *, reserve_s: float = 120.0, floor_s: float = 30.0):
    """Read until ``done(value)``; raise, quoting the last value, when the time left runs out."""
    budget = min(_ACTIVE_WAIT_S, max(floor_s, _left(ctx) - reserve_s))
    deadline = time.monotonic() + budget
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` draws; an acceptance raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _delete_vpc(ec2, vpc_id: str) -> None:
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


def _delete_monitor_and_wait(ctx, nfm, name: str) -> None:
    """Delete the performance monitor once it has left PENDING, then read until it is gone."""

    def settled():
        try:
            return nfm.get_performance_monitor(monitorName=name)["monitorStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise

    # A PENDING performance monitor refuses deletion with ConflictException.
    if _wait_for(ctx, settled, lambda s: s != "PENDING", f"performance monitor {name} settled",
                 reserve_s=0.0, floor_s=600.0) == "GONE":
        return
    try:
        nfm.delete_performance_monitor(monitorName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def gone():
        try:
            nfm.get_performance_monitor(monitorName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(ctx, gone, bool, f"performance monitor {name} gone", reserve_s=0.0, floor_s=120.0)


def _scope_ids(nfm) -> set:
    ids, token = set(), None
    while True:
        page = nfm.list_scopes(**({"nextToken": token} if token else {}))
        ids.update(s["scopeId"] for s in page["scopes"])
        token = page.get("nextToken")
        if not token:
            return ids


def _restore_scopes(ctx, nfm, before: set) -> None:
    """Delete the untagged scope a performance monitor brought into a Region that had none."""
    if before:
        return
    for scope_id in _scope_ids(nfm):
        try:
            scope = nfm.get_scope(scopeId=scope_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                continue
            raise
        if scope.get("tags"):
            continue

        def state(sid=scope_id):
            try:
                return nfm.get_scope(scopeId=sid)["status"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return "GONE"
                raise

        if _wait_for(ctx, state, lambda s: s != "IN_PROGRESS", f"scope {scope_id} settled", reserve_s=0.0, floor_s=300.0) == "GONE":
            continue
        try:
            nfm.delete_scope(scopeId=scope_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _wait_for(ctx, state, lambda s: s in ("GONE", "DEACTIVATED"), f"scope {scope_id} deleted", reserve_s=0.0, floor_s=300.0)


def _list_own(nfm, name: str) -> list:
    found = []
    token = None
    while True:
        kwargs = {"monitorType": "VPC", "maxResults": 25}
        if token:
            kwargs["nextToken"] = token
        page = nfm.list_performance_monitors(**kwargs)
        found.extend(m for m in page["monitors"] if m["monitorName"] == name)
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:api", "plane:control", "plane:data", "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """A performance monitor on its own VPC becomes ACTIVE and lists; a TOP_PATHS query on it runs to
    SUCCEEDED with typed, distinct columns and stays SUCCEEDED when stopped; deleted, it is gone.
    """
    nfm = ctx.client("networkflowmonitor")
    ec2 = ctx.client("ec2")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]

    vpc_name = ctx.unique_name("sim2real-nfm-pm-vpc-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{
            "ResourceType": "vpc",
            "Tags": [{"Key": "Name", "Value": vpc_name}, {"Key": "sim2real", "Value": CHECK}],
        }],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _delete_vpc(ec2, v))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned id {vpc_id!r}"
    vpc_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:vpc/{vpc_id}"

    scopes_before = _scope_ids(nfm)
    ctx.on_cleanup(lambda b=frozenset(scopes_before): _restore_scopes(ctx, nfm, b))

    name = ctx.unique_name("sim2real-nfm-pm-")
    targets = [{"type": "AWS::EC2::VPC", "identifier": vpc_arn}]
    created = nfm.create_performance_monitor(
        monitorName=name,
        targets=targets,
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _delete_monitor_and_wait(ctx, nfm, n))

    arn_shape = rf"arn:aws[a-z-]*:networkflowmonitor:{re.escape(ctx.region)}:{ctx.account}:performancemonitor/{re.escape(name)}"
    monitor_arn = created["monitorArn"]
    assert re.fullmatch(arn_shape, monitor_arn), f"monitorArn {monitor_arn!r} does not name {name!r}"
    assert created["monitorType"] == "VPC", f"monitorType {created['monitorType']!r}"
    assert created["monitorStatus"] in ("PENDING", "ACTIVE"), f"monitorStatus {created['monitorStatus']!r}"
    assert created.get("tags") == {"sim2real": CHECK}, f"tags echoed {created.get('tags')!r}"

    got = _wait_for(
        ctx,
        lambda: nfm.get_performance_monitor(monitorName=name),
        lambda r: r["monitorStatus"] == "ACTIVE",
        "performance monitor ACTIVE",
    )
    assert got["monitorArn"] == monitor_arn, f"GetPerformanceMonitor arn {got['monitorArn']!r}"
    assert got["monitorName"] == name, f"GetPerformanceMonitor name {got['monitorName']!r}"
    assert got["monitorType"] == "VPC", f"GetPerformanceMonitor type {got['monitorType']!r}"
    assert got["targets"] == targets, f"targets read back {got['targets']!r}, sent {targets!r}"
    assert got.get("tags") == {"sim2real": CHECK}, f"tags read back {got.get('tags')!r}"
    assert got["createdAt"] <= got["modifiedAt"], f"createdAt {got['createdAt']} after modifiedAt {got['modifiedAt']}"

    listed = _wait_for(ctx, lambda: _list_own(nfm, name), lambda m: len(m) == 1, "monitor listed")
    assert listed[0]["monitorArn"] == monitor_arn, f"listed arn {listed[0]['monitorArn']!r}"
    assert listed[0]["monitorStatus"] == "ACTIVE", f"listed status {listed[0]['monitorStatus']!r}"
    assert listed[0]["targets"] == targets, f"listed targets {listed[0]['targets']!r}"

    end = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    window = {"startTime": end - dt.timedelta(hours=1), "endTime": end, "queryType": "TOP_PATHS"}
    query_id = nfm.start_query_performance_monitor(monitorName=name, limit=10, **window)["queryId"]
    assert isinstance(query_id, str) and _QUERY_ID.fullmatch(query_id), (
        f"StartQueryPerformanceMonitor queryId is not a URL-safe base64 token: {len(query_id)} chars"
    )

    status = _wait_for(
        ctx,
        lambda: nfm.get_query_status_performance_monitor(monitorName=name, queryId=query_id)["status"],
        lambda s: s == "SUCCEEDED",
        "query SUCCEEDED",
    )
    assert status == "SUCCEEDED", f"query status {status!r}"

    results = nfm.get_query_results_performance_monitor(monitorName=name, queryId=query_id, maxResults=100)
    fields = results["fields"]
    names = [f["name"] for f in fields]
    assert all(isinstance(f["name"], str) and f["name"] and isinstance(f["type"], str) and f["type"] for f in fields), (
        f"every column carries a name and a type: {fields!r}"
    )
    assert len(set(names)) == len(names), f"column names repeat: {names!r}"
    # The fields a TOP_PATHS query can be filtered on are columns of its results.
    assert {"local_az_id", "remote_az_id", "impact_level"} <= set(names), f"columns {names!r}"
    # A VPC with no traffic may return no rows; any row present is a list of string cells.
    rows = results["data"]
    assert isinstance(rows, list) and len(rows) <= 10, f"{len(rows)} rows exceed the query limit of 10"
    for row in rows:
        assert isinstance(row, list) and all(isinstance(cell, str) for cell in row), f"row cells not strings: {row!r}"
        assert len(row) == len(fields), f"a row of {len(row)} cells under {len(fields)} columns"

    stopped = nfm.stop_query_performance_monitor(monitorName=name, queryId=query_id)
    assert {k for k in stopped if k != "ResponseMetadata"} == set(), f"StopQueryPerformanceMonitor answered {stopped!r}"
    after = nfm.get_query_status_performance_monitor(monitorName=name, queryId=query_id)["status"]
    assert after == "SUCCEEDED", f"stopping the finished query moved it to {after!r}"

    nfm.delete_performance_monitor(monitorName=name)
    for op, call in (
        ("GetPerformanceMonitor", lambda: nfm.get_performance_monitor(monitorName=name)),
        ("StartQueryPerformanceMonitor", lambda: nfm.start_query_performance_monitor(monitorName=name, **window)),
    ):
        code, message = _refusal(call)
        assert code == "ResourceNotFoundException", f"{op} after delete drew {code!r}"
        # "Monitor [<monitor ARN>] does not exist", the ARN graded by its shape and the monitor's name.
        assert message.startswith("Monitor [") and message.endswith(f"/{name}] does not exist"), (
            f"{op} after delete: message {message!r}"
        )
        assert _MONITOR_ARN.fullmatch(message[len("Monitor ["):-len("] does not exist")]), f"{op}: ARN in {message!r}"
    remaining = _wait_for(ctx, lambda: _list_own(nfm, name), lambda m: m == [], "monitor unlisted")
    assert remaining == [], f"deleted monitor still listed: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
