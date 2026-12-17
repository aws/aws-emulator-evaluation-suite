"""start-query-performance-monitor-limit-above-500-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-query-performance-monitor-limit-above-500-rejected"
GROUP = "performance-monitor"
SERVICES = ["networkflowmonitor"]

# A monitor created where the Region holds no scope stays PENDING for minutes; waits stop here.
_ACTIVE_WAIT_S = 900.0

# A performance monitor query id is an opaque URL-safe base64 token, unpadded.
_TOKEN = re.compile(r"[A-Za-z0-9_-]{200,2048}")


def _seconds_left(ctx, default: float = 900.0) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _poll(ctx, read, ready, label: str, *, keep_s: float = 120.0, min_s: float = 30.0):
    """Return the first read ``ready`` accepts; raise with the last read once the time is spent."""
    budget = min(_ACTIVE_WAIT_S, max(min_s, _seconds_left(ctx) - keep_s))
    deadline = time.monotonic() + budget
    nap = 1.0
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget:.0f}s, last read {seen!r}")
        time.sleep(nap)
        nap = min(2.0, nap * 1.5)


def _refused(fn):
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_vpc(ec2, vpc_id: str) -> None:
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


def _drop_monitor(ctx, nfm, name: str) -> None:
    """Delete the monitor after it leaves PENDING, and read until it no longer exists."""

    def status():
        try:
            return nfm.get_performance_monitor(monitorName=name)["monitorStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    # DeletePerformanceMonitor answers ConflictException while the monitor is PENDING.
    if _poll(ctx, status, lambda s: s != "PENDING", f"{name} out of PENDING", keep_s=0.0, min_s=600.0) is None:
        return
    try:
        nfm.delete_performance_monitor(monitorName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(ctx, status, lambda s: s is None, f"{name} deleted", keep_s=0.0, min_s=120.0)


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

        if _poll(ctx, state, lambda s: s != "IN_PROGRESS", f"scope {scope_id} settled", keep_s=0.0, min_s=300.0) == "GONE":
            continue
        try:
            nfm.delete_scope(scopeId=scope_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _poll(ctx, state, lambda s: s in ("GONE", "DEACTIVATED"), f"scope {scope_id} deleted", keep_s=0.0, min_s=300.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data", "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """StartQueryPerformanceMonitor accepts a limit of 500 and runs that query to SUCCEEDED, but
    refuses a limit of 501 on the same monitor and window with a ValidationException.
    """
    nfm = ctx.client("networkflowmonitor")
    ec2 = ctx.client("ec2")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.63.0.0/16",
        TagSpecifications=[{
            "ResourceType": "vpc",
            "Tags": [
                {"Key": "Name", "Value": ctx.unique_name("sim2real-nfm-limit-vpc-")},
                {"Key": "sim2real", "Value": CHECK},
            ],
        }],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _drop_vpc(ec2, v))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"unexpected VPC id shape {vpc_id!r}"

    scopes_before = _scope_ids(nfm)
    ctx.on_cleanup(lambda b=frozenset(scopes_before): _restore_scopes(ctx, nfm, b))

    name = ctx.unique_name("sim2real-nfm-limit-")
    made = nfm.create_performance_monitor(
        monitorName=name,
        targets=[{"type": "AWS::EC2::VPC", "identifier": f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:vpc/{vpc_id}"}],
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_monitor(ctx, nfm, n))
    arn_pattern = (rf"arn:aws[a-z-]*:networkflowmonitor:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                   rf"performancemonitor/{re.escape(name)}")
    assert re.fullmatch(arn_pattern, made["monitorArn"]), f"monitorArn {made['monitorArn']!r}"

    _poll(ctx, lambda: nfm.get_performance_monitor(monitorName=name)["monitorStatus"],
          lambda s: s == "ACTIVE", f"{name} ACTIVE")

    end = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    window = {"monitorName": name, "startTime": end - dt.timedelta(hours=1), "endTime": end, "queryType": "TOP_PATHS"}

    accepted = nfm.start_query_performance_monitor(limit=500, **window)["queryId"]
    assert isinstance(accepted, str) and _TOKEN.fullmatch(accepted), (
        f"limit=500 returned a queryId that is not a URL-safe base64 token: {len(accepted)} chars"
    )
    ctx.on_cleanup(lambda q=accepted: nfm.stop_query_performance_monitor(monitorName=name, queryId=q))
    final = _poll(ctx, lambda: nfm.get_query_status_performance_monitor(monitorName=name, queryId=accepted)["status"],
                  lambda s: s == "SUCCEEDED", "limit=500 query SUCCEEDED")
    assert final == "SUCCEEDED", f"limit=500 query ended {final!r}"

    got = _refused(lambda: nfm.start_query_performance_monitor(limit=501, **window))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '501' at 'limit' failed to satisfy constraint: "
        "Member must have value less than or equal to 500",
    ), f"limit=501 drew {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
