"""update-worker-refuses-stopping-a-worker-that-never-started-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-worker-refuses-stopping-a-worker-that-never-started-rejected"
GROUP = "worker-state"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_MANAGED_FLEET_POLICY = "AWSDeadlineCloud-FleetWorker"
_HOST = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0},
                {"name": "amount.worker.memory", "value": 2048.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}


def _managed_fleet_policy_document(ctx) -> str:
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


def _ignoring(undo, *absent: str):
    """A cleanup that treats only the resource's own not-found codes as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _backoff(call, *transient: str, tries: int = 10):
    """``call()``, repeated with growing pauses while it answers one of ``transient``."""
    pause = 1.0
    for attempt in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in transient or attempt == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _refused(fn) -> dict:
    """The whole error body ``fn`` is refused with; a success raises naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        body = {k: v for k, v in exc.response.items() if k not in ("ResponseMetadata", "Error")}
        return {"code": exc.response["Error"]["Code"], "message": exc.response["Error"]["Message"], **body}
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _await(ctx, read, ok, what: str, cap_s: float = 180.0):
    """Read until ``ok`` holds, pausing at most 2 s, within the check's remaining time."""
    stop = time.monotonic() + min(cap_s, max(ctx.time_left() - 30.0, 5.0))
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen; last read {seen!r}")
        time.sleep(2.0)


def _missing(read) -> bool:
    """True once ``read()`` answers ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _status(dl, farm: str, fleet: str, worker: str) -> str:
    return dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)["status"]


def _farm(ctx, dl) -> tuple[str, str]:
    """A farm, the log groups Deadline Cloud makes in it reaped, and a fleet role only it may assume."""
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_ignoring(lambda: _backoff(lambda: dl.delete_farm(farmId=farm), "ConflictException"),
                             "ResourceNotFoundException"))
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm}/"

    def drop_log_groups() -> None:
        quiet = 0
        for _ in range(15):
            found = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            quiet = quiet + 1 if not found else 0
            if quiet == 2:
                return
            for name in found:
                _ignoring(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2.0)
        raise AssertionError(f"log groups under {prefix} kept coming back")

    ctx.on_cleanup(drop_log_groups)

    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dlrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnEquals": {"aws:SourceArn": f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}"}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_MANAGED_FLEET_POLICY,
                        PolicyDocument=_managed_fleet_policy_document(ctx))
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_MANAGED_FLEET_POLICY),
                             "NoSuchEntity"))
    return farm, role_arn


def _fleet(ctx, dl, farm: str, role_arn: str) -> str:
    """An ACTIVE customer-managed fleet of the farm, deleted and awaited gone at cleanup."""
    # Deadline Cloud answers ValidationException until IAM has propagated the new role to it.
    fleet = _backoff(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn, maxWorkerCount=2,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1, "max": 4}, "memoryMiB": {"min": 1024, "max": 8192},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
        tags=_LABEL), "ValidationException", "AccessDeniedException")["fleetId"]

    def drop_fleet() -> None:
        _backoff(lambda: dl.delete_fleet(farmId=farm, fleetId=fleet), "ConflictException")
        _await(ctx, lambda: _missing(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), bool, "the fleet's deletion")

    ctx.on_cleanup(_ignoring(drop_fleet, "ResourceNotFoundException"))
    state = _await(ctx, lambda: dl.get_fleet(farmId=farm, fleetId=fleet)["status"],
                   lambda s: s != "CREATE_IN_PROGRESS", "the fleet's creation")
    assert state == "ACTIVE", f"the new fleet settled in {state!r}, expected ACTIVE"
    return fleet


def _worker(ctx, dl, farm: str, fleet: str, **create) -> str:
    """A CREATED worker of the fleet, stopped and deleted at cleanup."""
    worker = dl.create_worker(farmId=farm, fleetId=fleet, tags=_LABEL, **create)["workerId"]

    def drop_worker() -> None:
        if _status(dl, farm, fleet, worker) not in ("CREATED", "STOPPED"):
            dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED", capabilities=_HOST)
        _backoff(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker), "ConflictException")

    ctx.on_cleanup(_ignoring(drop_worker, "ResourceNotFoundException"))
    return worker



_TRANSITIONS = "[STARTED, STOPPING, NOT_COMPATIBLE, RUNNING, IDLE]"


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A worker that never started cannot be told to stop: UpdateWorker to STOPPING is a
    ConflictException naming CREATED and leaves it CREATED; once started, the same request is accepted."""
    dl = ctx.client("deadline")
    farm, role_arn = _farm(ctx, dl)
    fleet = _fleet(ctx, dl, farm, role_arn)
    worker = _worker(ctx, dl, farm, fleet)

    early = _refused(lambda: dl.update_worker(
        farmId=farm, fleetId=fleet, workerId=worker, status="STOPPING", capabilities=_HOST))
    assert (early["code"], early["message"]) == (
        "ConflictException",
        f"Request could not be completed. Status CREATED of resource {worker} does not permit the "
        f"operation. The valid statuses are {_TRANSITIONS}",
    ), f"stopping a worker that never started got {early!r}"
    assert (early.get("reason"), early.get("resourceType"), early.get("resourceId")) == (
        "STATUS_CONFLICT", "worker", worker), f"the conflict names the wrong cause or resource: {early!r}"
    assert early.get("context", {}).get("status") == "CREATED", f"the conflict context is {early!r}"
    assert _status(dl, farm, fleet, worker) == "CREATED", "the refused stop still moved the worker"

    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST)
    _await(ctx, lambda: _status(dl, farm, fleet, worker), lambda s: s == "STARTED", "the worker's start")
    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPING", capabilities=_HOST)
    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED", capabilities=_HOST)
    _await(ctx, lambda: _status(dl, farm, fleet, worker), lambda s: s == "STOPPED", "the worker's stop")

    # Only a STOPPED worker can be deleted, so the delete proves the stop took effect.
    dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker)
    gone = _refused(lambda: dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker))
    assert (gone["code"], gone["message"]) == (
        "ResourceNotFoundException", f"Resource of type worker with id {worker} does not exist.",
    ), f"reading the deleted worker got {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
