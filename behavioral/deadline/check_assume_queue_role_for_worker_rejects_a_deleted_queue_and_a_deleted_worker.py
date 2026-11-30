"""assume-queue-role-for-worker-rejects-a-deleted-queue-and-a-deleted-worker."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-queue-role-for-worker-rejects-a-deleted-queue-and-a-deleted-worker"
GROUP = "worker-credentials"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_WORKER_POLICY = "AWSDeadlineCloud-FleetWorker"
_HOST_CAPS = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0},
                {"name": "amount.worker.memory", "value": 2048.0}],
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


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker asking for a queue's credentials is told which resource is gone: a deleted queue,
    and once the worker itself is deleted, the worker, while a live queue it does not serve is a conflict."""
    dl = ctx.client("deadline")
    farm = _new_farm(ctx, dl)
    fleet = _new_fleet(ctx, dl, farm)
    live_queue = _new_queue(ctx, dl, farm)
    doomed_queue = _new_queue(ctx, dl, farm)
    worker = _new_started_worker(ctx, dl, farm, fleet)

    granted = dl.assume_fleet_role_for_worker(farmId=farm, fleetId=fleet, workerId=worker)
    assert set(granted["credentials"]) == {"accessKeyId", "secretAccessKey", "sessionToken", "expiration"}, (
        f"the started worker's fleet credentials carry the members {sorted(granted['credentials'])!r}"
    )
    unserved = _refusal(lambda: dl.assume_queue_role_for_worker(
        farmId=farm, fleetId=fleet, workerId=worker, queueId=live_queue))
    assert unserved == ("ConflictException", f"Worker {worker} is not working on queue {live_queue}."), (
        f"a live queue the worker does not serve answered {unserved!r}"
    )

    _drop_queue(dl, farm, doomed_queue)
    gone_queue = _refusal(lambda: dl.assume_queue_role_for_worker(
        farmId=farm, fleetId=fleet, workerId=worker, queueId=doomed_queue))
    assert gone_queue == ("ResourceNotFoundException",
                          f"Resource of type queue with id {doomed_queue} does not exist."), (
        f"the deleted queue answered {gone_queue!r}"
    )

    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED", capabilities=_HOST_CAPS)
    dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker)
    _until(lambda: _missing(lambda: dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)),
           "the deleted worker to read as missing", 60)
    gone_worker = _refusal(lambda: dl.assume_queue_role_for_worker(
        farmId=farm, fleetId=fleet, workerId=worker, queueId=live_queue))
    assert gone_worker == ("ResourceNotFoundException",
                           f"Resource of type worker with id {worker} does not exist."), (
        f"the deleted worker asking for the live queue's role answered {gone_worker!r}"
    )


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; an answer instead of an error fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered with {sorted(answer)!r}")


def _missing(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _until(cond, what: str, budget_s: float):
    """Poll ``cond`` every 2 s until it is truthy; raise naming ``what`` when ``budget_s`` runs out."""
    stop = time.monotonic() + budget_s
    while True:
        seen = cond()
        if seen:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"waited {budget_s:.0f}s for {what}")
        time.sleep(2)


def _patient(call, *busy: str, tries: int = 8):
    """``call()``, retried with backoff while it answers a code in ``busy`` (IAM propagation, settling)."""
    pause = 1.5
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in busy or n == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _cleanup(undo, *gone: str):
    """A teardown that raises unless ``undo`` succeeds or answers one of the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _new_farm(ctx, dl) -> str:
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_cleanup(lambda: _patient(lambda: dl.delete_farm(farmId=farm), "ConflictException"),
                            "ResourceNotFoundException"))
    ctx.on_cleanup(_farm_log_reaper(ctx, farm))
    return farm


def _farm_log_reaper(ctx, farm: str):
    """Deletes the log groups the service opens for the farm's fleets and queues, until two reads find none."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm}/"

    def reap() -> None:
        quiet = 0
        for _ in range(15):
            found = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            for name in found:
                _cleanup(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            quiet = quiet + 1 if not found else 0
            if quiet == 2:
                return
            time.sleep(2)
        raise AssertionError(f"log groups under the farm prefix kept returning: {len(found)} left")

    return reap


def _new_fleet(ctx, dl, farm: str) -> str:
    """An ACTIVE customer-managed Linux fleet whose role trusts the credentials service for this farm only."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dl-fleetrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnEquals": {"aws:SourceArn": f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}"}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_WORKER_POLICY,
                        PolicyDocument=_worker_policy_document(ctx))
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_WORKER_POLICY), "NoSuchEntity"))

    fleet = _patient(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn, maxWorkerCount=2,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1, "max": 8}, "memoryMiB": {"min": 512, "max": 16384},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
        tags=_LABEL), "ValidationException", "AccessDeniedException")["fleetId"]

    def remove() -> None:
        _patient(lambda: dl.delete_fleet(farmId=farm, fleetId=fleet), "ConflictException")
        _until(lambda: _missing(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), "the fleet to be deleted", 240)

    ctx.on_cleanup(_cleanup(remove, "ResourceNotFoundException"))
    status = _until(lambda: (lambda s: s if s != "CREATE_IN_PROGRESS" else None)(
        dl.get_fleet(farmId=farm, fleetId=fleet)["status"]), "the fleet to leave CREATE_IN_PROGRESS", 180)
    assert status == "ACTIVE", f"the new fleet settled in {status!r}, not ACTIVE"
    return fleet


def _new_queue(ctx, dl, farm: str) -> str:
    queue = dl.create_queue(farmId=farm, displayName=ctx.unique_name("sim2real-queue-"),
                            jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABEL)["queueId"]
    ctx.on_cleanup(_cleanup(lambda: _drop_queue(dl, farm, queue), "ResourceNotFoundException"))
    return queue


def _drop_queue(dl, farm: str, queue: str) -> None:
    _patient(lambda: dl.delete_queue(farmId=farm, queueId=queue), "ConflictException")
    _until(lambda: _missing(lambda: dl.get_queue(farmId=farm, queueId=queue)), "the queue to be deleted", 120)


def _new_started_worker(ctx, dl, farm: str, fleet: str) -> str:
    worker = dl.create_worker(farmId=farm, fleetId=fleet, tags=_LABEL)["workerId"]

    def retire() -> None:
        state = dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)["status"]
        if state not in ("CREATED", "STOPPED"):
            dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED", capabilities=_HOST_CAPS)
        _patient(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker), "ConflictException")

    ctx.on_cleanup(_cleanup(retire, "ResourceNotFoundException"))
    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST_CAPS)
    return worker


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
