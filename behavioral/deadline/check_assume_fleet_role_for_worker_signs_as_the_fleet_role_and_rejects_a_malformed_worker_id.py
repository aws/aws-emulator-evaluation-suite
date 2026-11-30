"""assume-fleet-role-for-worker-signs-as-the-fleet-role-and-rejects-a-malformed-worker-id."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-fleet-role-for-worker-signs-as-the-fleet-role-and-rejects-a-malformed-worker-id"
GROUP = "worker-data-plane"
SERVICES = ["deadline"]

_TAG = {"sim2real": CHECK}
_WORKER_POLICY = "AWSDeadlineCloud-FleetWorker"
_HOST = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0}, {"name": "amount.worker.memory", "value": 2048.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}


def _worker_policy_document(ctx) -> str:
    """The statements of the AWS-managed AWSDeadlineCloud-FleetWorker policy, as an inline policy."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "RunTasksPermissions",
                "Effect": "Allow",
                "Action": [
                    "deadline:AssumeFleetRoleForWorker",
                    "deadline:UpdateWorker",
                    "deadline:UpdateWorkerSchedule",
                    "deadline:BatchGetJobEntity",
                    "deadline:AssumeQueueRoleForWorker"
                ],
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "aws:PrincipalAccount": "${aws:ResourceAccount}"
                    }
                }
            }
        ]
    })


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker of a fleet gets temporary credentials that sign as the fleet's role, from creation on,
    while a malformed worker id is refused as invalid and an unknown well-formed one as not found.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/APIReference/API_AssumeFleetRoleForWorker.html
    """
    dl = ctx.client("deadline")
    farm, farm_arn = _farm(ctx, dl)
    role_name, role_arn = _fleet_role(ctx, farm_arn)
    fleet = _fleet(ctx, dl, farm, role_arn)
    worker = _worker(ctx, dl, farm, fleet, start=False)
    read = dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)
    assert read["status"] == "CREATED", f"a worker never started reads {read['status']!r}, expected CREATED"

    creds = dl.assume_fleet_role_for_worker(farmId=farm, fleetId=fleet, workerId=worker)["credentials"]
    assert sorted(creds) == ["accessKeyId", "expiration", "secretAccessKey", "sessionToken"], (
        f"expected a temporary key with its expiration, got members {sorted(creds)!r}"
    )
    expiry = creds["expiration"]
    assert isinstance(expiry, datetime.datetime) and expiry.tzinfo is not None, (
        f"the expiration is not a zoned timestamp: {expiry!r}"
    )
    assert expiry > read["createdAt"], "the fleet credentials expire before the worker they were issued to was created"
    sts = ctx.client("sts", creds={
        "aws_access_key_id": creds["accessKeyId"],
        "aws_secret_access_key": creds["secretAccessKey"],
        "aws_session_token": creds["sessionToken"],
    })
    who = _while_busy(sts.get_caller_identity, codes=("InvalidClientTokenId",))
    path = who["Arn"].split(":", 5)[5].split("/")
    assert who["Account"] == ctx.account, "the fleet credentials sign in another account"
    assert path[:2] == ["assumed-role", role_name], (
        f"the credentials must sign as the fleet's role; got a {path[0]!r} identity naming "
        f"{'the fleet role' if path[1:2] == [role_name] else 'another role'}"
    )

    malformed = "worker-" + "Z" * 32
    assert len(malformed) == len(worker) and not re.fullmatch(_WORKER_ID, malformed), (
        "the malformed id must have a real id's length and differ from it only in its characters"
    )
    got = _refusal(lambda: dl.assume_fleet_role_for_worker(farmId=farm, fleetId=fleet, workerId=malformed))
    assert got == ("ValidationException",
                   'Total 1 validation error found\n workerId\n string does not match regex "^worker-[0-9a-f]{32}$"'), (
        f"a worker id outside the documented pattern gave {got!r}"
    )
    unknown = _shaped("worker-" + "0" * 32, _WORKER_ID)
    got = _refusal(lambda: dl.assume_fleet_role_for_worker(farmId=farm, fleetId=fleet, workerId=unknown))
    assert got == ("ResourceNotFoundException", f"Resource of type worker with id {unknown} does not exist."), (
        f"a well-formed id naming no worker gave {got!r}"
    )

    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST)
    status = dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)["status"]
    assert status == "STARTED", f"the worker reads {status!r} after it reported STARTED"
    again = dl.assume_fleet_role_for_worker(farmId=farm, fleetId=fleet, workerId=worker)["credentials"]
    renewed = ctx.client("sts", creds={
        "aws_access_key_id": again["accessKeyId"],
        "aws_secret_access_key": again["secretAccessKey"],
        "aws_session_token": again["sessionToken"],
    })
    who = _while_busy(renewed.get_caller_identity, codes=("InvalidClientTokenId",))
    assert who["Arn"].split(":", 5)[5].split("/")[:2] == ["assumed-role", role_name], (
        "once STARTED, the worker's fleet credentials no longer sign as the fleet's role"
    )


_WORKER_ID = r"worker-[0-9a-f]{32}"


def _shaped(value: str, pattern: str) -> str:
    """``value`` once it matches the documented identifier ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{value!r} does not match {pattern}"
    return value


def _undo(fn, *absent: str):
    """A cleanup calling ``fn``; it returns quietly only on the resource's own not-found codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _poll(read, ok, label: str, *, limit_s: float = 150.0):
    """Read until ``ok`` holds; raise naming the last value once the limit passes."""
    stop = time.monotonic() + limit_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: still not reached after {limit_s:.0f}s, last read {seen!r}")
        time.sleep(2)


def _while_busy(fn, *, codes: tuple[str, ...] = ("ConflictException",), tries: int = 8):
    """``fn()`` repeated with backoff while Deadline Cloud answers one of ``codes``."""
    pause = 2.0
    for n in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or n == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable: the last attempt either returns or raises")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn()`` is refused with; a success raises, naming what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded with members {sorted(out)!r}")


def _is_gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _farm(ctx, dl) -> tuple[str, str]:
    """A new farm, its ARN, and a cleanup that also removes the log groups made under it."""
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_TAG)["farmId"]
    ctx.on_cleanup(_undo(lambda: _while_busy(lambda: dl.delete_farm(farmId=farm)), "ResourceNotFoundException"))
    _shaped(farm, r"farm-[0-9a-f]{32}")
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm}/"

    def drop_logs() -> None:
        quiet = 0
        for _ in range(15):
            found = [g["logGroupName"] for g in logs.describe_log_groups(logGroupNamePrefix=prefix)["logGroups"]]
            quiet = 0 if found else quiet + 1
            if quiet == 2:
                return
            for name in found:
                _undo(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"log groups under {prefix} were still present: {found!r}")

    ctx.on_cleanup(drop_logs)
    return farm, f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}"


def _fleet_role(ctx, farm_arn: str) -> tuple[str, str]:
    """A worker role Deadline Cloud's credentials service may assume on behalf of this farm only."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dlw-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}, "ArnEquals": {"aws:SourceArn": farm_arn}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_WORKER_POLICY,
                        PolicyDocument=_worker_policy_document(ctx))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_WORKER_POLICY), "NoSuchEntity"))
    return name, arn


def _fleet(ctx, dl, farm: str, role_arn: str) -> str:
    """An ACTIVE customer-managed Linux fleet of one worker; its cleanup waits until it is gone."""
    fleet = _while_busy(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn, maxWorkerCount=1,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1}, "memoryMiB": {"min": 512},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
        tags=_TAG,
    ), codes=("ValidationException", "AccessDeniedException"))["fleetId"]

    def drop() -> None:
        _while_busy(lambda: dl.delete_fleet(farmId=farm, fleetId=fleet))
        _poll(lambda: _is_gone(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), bool, "fleet deleted", limit_s=240)

    ctx.on_cleanup(_undo(drop, "ResourceNotFoundException"))
    _shaped(fleet, r"fleet-[0-9a-f]{32}")
    status = _poll(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)["status"],
                   lambda s: s != "CREATE_IN_PROGRESS", "fleet created")
    assert status == "ACTIVE", f"the new fleet settled in {status!r}, expected ACTIVE"
    return fleet


def _worker(ctx, dl, farm: str, fleet: str, *, start: bool = True) -> str:
    """A worker of the fleet, STARTED with capabilities the fleet accepts unless ``start`` is false."""
    worker = dl.create_worker(farmId=farm, fleetId=fleet, tags=_TAG)["workerId"]

    def drop() -> None:
        if dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)["status"] != "STOPPED":
            _while_busy(lambda: dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED"))
        _while_busy(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker))

    ctx.on_cleanup(_undo(drop, "ResourceNotFoundException"))
    _shaped(worker, _WORKER_ID)
    if start:
        dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST)
    return worker


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
