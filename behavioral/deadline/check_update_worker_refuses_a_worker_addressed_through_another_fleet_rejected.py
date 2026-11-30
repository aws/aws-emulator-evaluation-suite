"""update-worker-refuses-a-worker-addressed-through-another-fleet-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-worker-refuses-a-worker-addressed-through-another-fleet-rejected"
GROUP = "worker-scope"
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


def _workers(dl, farm: str, fleet: str) -> set:
    out, token = set(), None
    while True:
        page = dl.list_workers(farmId=farm, fleetId=fleet, **({"nextToken": token} if token else {}))
        out |= {w["workerId"] for w in page["workers"]}
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A worker is found only under the fleet that registered it: UpdateWorker through another fleet
    of the same farm is ResourceNotFoundException and changes nothing, through its own fleet it starts."""
    dl = ctx.client("deadline")
    farm, role_arn = _farm(ctx, dl)
    home = _fleet(ctx, dl, farm, role_arn)
    other = _fleet(ctx, dl, farm, role_arn)
    worker = _worker(ctx, dl, farm, home)

    stray = _refused(lambda: dl.update_worker(
        farmId=farm, fleetId=other, workerId=worker, status="STARTED", capabilities=_HOST))
    assert (stray["code"], stray["message"]) == (
        "ResourceNotFoundException", f"Resource of type worker with id {worker} does not exist.",
    ), f"updating the worker through a fleet it does not belong to got {stray!r}"
    assert (stray.get("resourceType"), stray.get("resourceId")) == ("worker", worker), (
        f"the refusal names the wrong resource: {stray!r}"
    )
    assert _status(dl, farm, home, worker) == "CREATED", "the misaddressed update still moved the worker"
    assert worker not in _workers(dl, farm, other), "the worker was listed under the fleet it was addressed through"
    assert _workers(dl, farm, home) == {worker}, "its own fleet no longer lists exactly the one worker"

    answer = dl.update_worker(farmId=farm, fleetId=home, workerId=worker, status="STARTED", capabilities=_HOST)
    log = answer.get("log", {})
    assert (log.get("logDriver"), log.get("options")) == (
        "awslogs", {"logGroupName": f"/aws/deadline/{farm}/{home}", "logStreamName": worker},
    ), f"the started worker's log goes to the wrong place: {log!r}"
    assert "error" not in log, f"the worker's log configuration reports an error: {log!r}"
    _await(ctx, lambda: _status(dl, farm, home, worker), lambda s: s == "STARTED", "the worker's start")
    gone = _refused(lambda: dl.get_worker(farmId=farm, fleetId=other, workerId=worker))
    assert (gone["code"], gone["message"]) == (
        "ResourceNotFoundException", f"Resource of type worker with id {worker} does not exist.",
    ), f"reading the started worker through the other fleet got {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
