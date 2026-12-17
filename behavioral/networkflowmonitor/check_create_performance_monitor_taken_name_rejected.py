"""create-performance-monitor-taken-name-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-performance-monitor-taken-name-rejected"
GROUP = "conflict"
SERVICES = ["networkflowmonitor"]


def _budget_s(ctx, cap_s: float) -> float:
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


def _refusal(fn) -> dict:
    """The Error of the ClientError ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _read_status(nfm, name: str) -> str | None:
    try:
        return nfm.get_performance_monitor(monitorName=name)["monitorStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _poll(nfm, name: str, stop, budget_s: float) -> str | None:
    """Read the status until ``stop(status)`` holds or the budget runs out; return the last one."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    status = _read_status(nfm, name)
    while not stop(status) and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
        status = _read_status(nfm, name)
    return status


def _remove(ctx, nfm, name: str) -> None:
    """Wait out PENDING, delete, then wait until the monitor reads as not found."""
    if _poll(nfm, name, lambda s: s != "PENDING", _budget_s(ctx, 900)) is None:
        return
    nfm.delete_performance_monitor(monitorName=name)
    last = _poll(nfm, name, lambda s: s is None, _budget_s(ctx, 600))
    if last is not None:
        raise AssertionError(f"performance monitor {name!r} still reads {last!r} after delete")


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


def _own_vpc(ctx, ec2, cidr: str, label: str) -> str:
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    return vpc_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """A second CreatePerformanceMonitor naming a taken monitor name with a new client token is
    refused with ConflictException and leaves the first monitor's target as it was, while a retry
    with the original token and a fresh name on the other VPC are both accepted.
    """
    nfm = ctx.client("networkflowmonitor")
    ec2 = ctx.client("ec2")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name("sim2real-behav-nfm-taken-")
    other = ctx.unique_name("sim2real-behav-nfm-free-")

    def vpc_target(vpc_id: str) -> dict:
        return {"type": "AWS::EC2::VPC",
                "identifier": f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:vpc/{vpc_id}"}

    first = vpc_target(_own_vpc(ctx, ec2, "10.63.0.0/16", name))
    second = vpc_target(_own_vpc(ctx, ec2, "10.64.0.0/16", other))
    token = str(uuid.uuid4())
    prior_scopes = _scope_ids(nfm)
    ctx.on_cleanup(lambda: _restore_scopes(ctx, nfm, prior_scopes))

    made = nfm.create_performance_monitor(monitorName=name, targets=[first], clientToken=token)
    ctx.on_cleanup(lambda n=name: _remove(ctx, nfm, n))

    again = nfm.create_performance_monitor(monitorName=name, targets=[first], clientToken=token)
    assert again["monitorArn"] == made["monitorArn"], (
        f"a retry with the same client token returned {again['monitorArn']!r}, "
        f"not the monitor the first call made"
    )

    err = _refusal(lambda: nfm.create_performance_monitor(
        monitorName=name, targets=[second], clientToken=str(uuid.uuid4())))
    assert err["Code"] == "ConflictException", f"a taken name was refused with {err['Code']!r}"
    expected = f"A monitor with name [{name}] already exists for this account"
    assert err["Message"] == expected, f"the refusal said {err['Message']!r}"

    kept = nfm.get_performance_monitor(monitorName=name)
    assert kept["monitorArn"] == made["monitorArn"], f"the monitor ARN became {kept['monitorArn']!r}"
    assert kept["targets"] == [first], f"the refused create changed the targets to {kept['targets']!r}"

    control = nfm.create_performance_monitor(
        monitorName=other, targets=[second], clientToken=str(uuid.uuid4()))
    ctx.on_cleanup(lambda n=other: _remove(ctx, nfm, n))
    assert control["monitorArn"] != made["monitorArn"], "a fresh name reused the taken monitor's ARN"
    read = nfm.get_performance_monitor(monitorName=other)
    assert read["targets"] == [second], f"the fresh-name monitor reads targets {read['targets']!r}"

    # Removed here rather than in cleanup, whose budget is too short for PENDING and scope waits.
    _remove(ctx, nfm, other)
    _remove(ctx, nfm, name)
    _restore_scopes(ctx, nfm, prior_scopes)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
