"""performance-monitor-active-listed-then-gone-after-delete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "performance-monitor-active-listed-then-gone-after-delete"
GROUP = "lifecycle"
SERVICES = ["networkflowmonitor"]

_TAG = {"sim2real": "performance-monitor-active-listed"}


def _budget_s(ctx, cap_s: float) -> float:
    """At most ``cap_s``, and never more than the run has left (with a floor)."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(30.0, min(cap_s, left - 60.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _status(nfm, name: str) -> str | None:
    """The monitor's status, or None once GetPerformanceMonitor answers not found."""
    try:
        return nfm.get_performance_monitor(monitorName=name)["monitorStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _wait_status(nfm, name: str, wanted: str | None, budget_s: float) -> str | None:
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = _status(nfm, name)
        if status == wanted or status == "ERROR":
            return status
        if time.monotonic() > deadline:
            return status
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _delete_monitor(ctx, nfm, name: str) -> None:
    """Delete once the monitor has left PENDING, then wait until it reads as not found."""
    if _status(nfm, name) is None:
        return
    _wait_status(nfm, name, "ACTIVE", _budget_s(ctx, 900))
    nfm.delete_performance_monitor(monitorName=name)
    left = _wait_status(nfm, name, None, _budget_s(ctx, 600))
    if left is not None:
        raise AssertionError(f"performance monitor still reads {left!r} after its delete")


def _scope_ids(nfm) -> set:
    """Ids of every scope in the account that is not DEACTIVATED, following nextToken."""
    ids, token = set(), None
    for _ in range(20):
        page = nfm.list_scopes(**({"nextToken": token} if token else {}))
        ids |= {s["scopeId"] for s in page["scopes"] if s["status"] != "DEACTIVATED"}
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListScopes kept returning a nextToken after 20 pages")


def _restore_scopes(ctx, nfm, prior: set) -> None:
    """Delete each scope that appeared since ``prior`` was read, waiting until it is DEACTIVATED.

    A performance monitor created without a scopeArn can leave the account a scope of its own.
    """
    for scope_id in sorted(_scope_ids(nfm) - prior):
        pause = 2.0
        for attempt in range(10):
            try:
                nfm.delete_scope(scopeId=scope_id)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    break
                if code != "ConflictException" or attempt == 9:
                    raise
                time.sleep(pause)
                pause = min(pause * 2, 60.0)
        deadline = time.monotonic() + _budget_s(ctx, 900)
        pause = 2.0
        while True:
            try:
                status = nfm.get_scope(scopeId=scope_id)["status"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    break
                raise
            if status == "DEACTIVATED":
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"a scope left by the run still reads {status!r}")
            time.sleep(pause)
            pause = min(pause * 2, 20.0)


def _listed(nfm, **filters) -> dict:
    """Every listed performance monitor by name, following nextToken."""
    found, token = {}, None
    for _ in range(40):
        kwargs = dict(filters, **({"nextToken": token} if token else {}))
        page = nfm.list_performance_monitors(**kwargs)
        for m in page["monitors"]:
            found[m["monitorName"]] = m
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListPerformanceMonitors kept returning a nextToken after 40 pages")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control",
      "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """A performance monitor on the caller's own VPC settles ACTIVE, carries its VPC target and tags
    on every read path (Get, filtered List, ListTagsForResource), and after DeletePerformanceMonitor
    no longer reads, lists or deletes.

    Reference: https://docs.aws.amazon.com/networkflowmonitor/2.0/APIReference/API_CreatePerformanceMonitor.html
    """
    nfm = ctx.client("networkflowmonitor")
    ec2 = ctx.client("ec2")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name("sim2real-behav-nfm-perf-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.62.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    vpc_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:vpc/{vpc_id}"
    target = {"type": "AWS::EC2::VPC", "identifier": vpc_arn}
    prior_scopes = _scope_ids(nfm)
    ctx.on_cleanup(lambda: _restore_scopes(ctx, nfm, prior_scopes))

    created = nfm.create_performance_monitor(monitorName=name, targets=[target], tags=_TAG)
    ctx.on_cleanup(lambda n=name: _delete_monitor(ctx, nfm, n))
    arn = created["monitorArn"]
    arn_re = rf"^arn:aws[a-z-]*:networkflowmonitor:{re.escape(ctx.region)}:{ctx.account}:performancemonitor/{re.escape(name)}$"
    assert re.match(arn_re, arn), f"CreatePerformanceMonitor returned monitorArn {arn!r}"
    assert created["monitorType"] == "VPC", f"monitorType was {created['monitorType']!r}"

    final = _wait_status(nfm, name, "ACTIVE", _budget_s(ctx, 900))
    assert final == "ACTIVE", f"performance monitor settled at {final!r}, expected 'ACTIVE'"

    got = nfm.get_performance_monitor(monitorName=name)
    assert got["monitorArn"] == arn, f"GetPerformanceMonitor monitorArn {got['monitorArn']!r} != create's"
    assert got["targets"] == [target], f"GetPerformanceMonitor targets were {got['targets']!r}"
    assert got.get("tags") == _TAG, f"GetPerformanceMonitor tags were {got.get('tags')!r}"
    assert got["createdAt"] <= got["modifiedAt"], (
        f"createdAt {got['createdAt']!r} is after modifiedAt {got['modifiedAt']!r}"
    )

    active = _listed(nfm, monitorStatus="ACTIVE", monitorType="VPC")
    assert name in active, f"the monitor is missing from the ACTIVE listing of {len(active)} monitor(s)"
    row = active[name]
    assert (row["monitorArn"], row["monitorStatus"], row["targets"]) == (arn, "ACTIVE", [target]), (
        f"the ACTIVE listing row was {row!r}"
    )
    inactive = _listed(nfm, monitorStatus="INACTIVE")
    assert name not in inactive, f"an ACTIVE monitor was listed under INACTIVE: {inactive[name]!r}"

    tag_read = nfm.list_tags_for_resource(resourceArn=arn)["tags"]
    assert tag_read == _TAG, f"ListTagsForResource on the monitor returned {tag_read!r}"

    nfm.delete_performance_monitor(monitorName=name)
    gone = _wait_status(nfm, name, None, _budget_s(ctx, 600))
    assert gone is None, f"after DeletePerformanceMonitor the monitor still reads {gone!r}"
    assert name not in _listed(nfm), "a deleted performance monitor is still listed"
    try:
        nfm.delete_performance_monitor(monitorName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        assert err["Code"] == "ResourceNotFoundException", f"a second delete raised {err['Code']!r}"
        assert err["Message"] == f"Monitor [{arn}] does not exist", f"a second delete said {err['Message']!r}"
    else:
        raise AssertionError("deleting an already deleted performance monitor succeeded")

    _restore_scopes(ctx, nfm, prior_scopes)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
