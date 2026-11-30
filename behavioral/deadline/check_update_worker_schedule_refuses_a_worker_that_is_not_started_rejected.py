"""update-worker-schedule-refuses-a-worker-that-is-not-started-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-worker-schedule-refuses-a-worker-that-is-not-started-rejected"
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
_SCHEDULABLE = "[STARTED, STOPPING, NOT_COMPATIBLE, RUNNING, IDLE]"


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


def _setup(ctx, dl) -> tuple[str, str]:
    """A farm holding one customer-managed fleet whose role only this farm may assume."""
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

    # Deadline Cloud answers ValidationException until IAM has propagated the new role to it.
    fleet = _backoff(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn, maxWorkerCount=1,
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
    return farm, fleet


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A worker asks for its schedule only while started: CREATED and STOPPED workers are refused
    with ConflictException naming their status, and the refusal leaves the status as it was."""
    dl = ctx.client("deadline")
    farm, fleet = _setup(ctx, dl)

    worker = dl.create_worker(farmId=farm, fleetId=fleet, tags=_LABEL)["workerId"]

    def drop_worker() -> None:
        if _status(dl, farm, fleet, worker) not in ("CREATED", "STOPPED"):
            dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED", capabilities=_HOST)
        _backoff(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker), "ConflictException")

    ctx.on_cleanup(_ignoring(drop_worker, "ResourceNotFoundException"))

    before = _refused(lambda: dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker))
    assert (before["code"], before["message"]) == (
        "ConflictException",
        f"Request could not be completed. Status CREATED of resource {worker} does not permit the "
        f"operation. The valid statuses are {_SCHEDULABLE}",
    ), f"a CREATED worker's schedule request got {before!r}"
    assert (before.get("reason"), before.get("resourceType"), before.get("resourceId")) == (
        "STATUS_CONFLICT", "worker", worker), f"the conflict names the wrong cause or resource: {before!r}"
    assert _status(dl, farm, fleet, worker) == "CREATED", "a refused schedule request moved the worker"

    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST)
    _await(ctx, lambda: _status(dl, farm, fleet, worker), lambda s: s == "STARTED", "the worker's start")
    # A fleet just created may not yet be known to the scheduler, which says so with a ValidationException.
    started = _backoff(lambda: dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker),
                       "ValidationException", "ConflictException")
    assert (started["assignedSessions"], started["cancelSessionActions"]) == ({}, {}), (
        f"a fleet serving no queue handed the started worker work: {started!r}"
    )

    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED", capabilities=_HOST)
    _await(ctx, lambda: _status(dl, farm, fleet, worker), lambda s: s == "STOPPED", "the worker's stop")
    after = _refused(lambda: dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker))
    assert (after["code"], after["message"]) == (
        "ConflictException",
        f"Request could not be completed. Status STOPPED of resource {worker} does not permit the "
        f"operation. The valid statuses are {_SCHEDULABLE}",
    ), f"a STOPPED worker's schedule request got {after!r}"
    assert _status(dl, farm, fleet, worker) == "STOPPED", "a refused schedule request moved the worker"

    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST)
    _await(ctx, lambda: _status(dl, farm, fleet, worker), lambda s: s == "STARTED", "the worker's restart")
    again = _backoff(lambda: dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker),
                     "ValidationException")
    assert (again["assignedSessions"], again["cancelSessionActions"]) == ({}, {}), (
        f"the restarted worker's schedule was {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
