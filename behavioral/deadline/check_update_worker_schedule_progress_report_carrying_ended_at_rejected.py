"""update-worker-schedule-progress-report-carrying-ended-at-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-worker-schedule-progress-report-carrying-ended-at-rejected"
GROUP = "worker-schedule"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_WORKER_POLICY = "AWSDeadlineCloud-FleetWorker"
_HOST = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0}, {"name": "amount.worker.memory", "value": 2048.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}
_LIVE_ACTION = ("ASSIGNED", "SCHEDULED", "RUNNING", "INTERRUPTING")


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
    """A worker's progress report on a running session action may not carry endedAt: the schedule
    update is refused and the action is untouched, while the same report without it is recorded."""
    dl = ctx.client("deadline")
    farm, fleet, queue, worker = _estate(ctx, dl)
    job, action_id = _assigned_action(ctx, dl, farm, fleet, queue, worker)

    def action():
        record = dl.get_session_action(farmId=farm, queueId=queue, jobId=job, sessionActionId=action_id)
        record.pop("ResponseMetadata", None)
        return record

    before = action()
    assert before["status"] in _LIVE_ACTION, f"the assigned action should be live, got {before['status']!r}"
    started = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    progress = {"startedAt": started, "updatedAt": started, "progressPercent": 40.0, "progressMessage": "rendering"}

    refused = _refusal(lambda: dl.update_worker_schedule(
        farmId=farm, fleetId=fleet, workerId=worker,
        updatedSessionActions={action_id: dict(progress, endedAt=started)}))
    assert (refused["Code"], refused["Message"]) == (
        "ValidationException", "Failed to update session action: endedAt cannot be provided for update actions"
    ), f"a progress report with endedAt should be refused as invalid, got {refused!r}"
    after = action()
    changed = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
    assert after == before, f"the refused report changed the session action's {changed!r}"

    dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker,
                              updatedSessionActions={action_id: progress})
    running = _until(action, lambda a: a.get("progressPercent") == 40.0, "the progress report recorded", 60)
    assert running["status"] == "RUNNING", f"an action reporting progress should be RUNNING, got {running['status']!r}"
    assert running.get("progressMessage") == "rendering", (
        f"the recorded progress message is {running.get('progressMessage')!r}, expected 'rendering'"
    )

    ended = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker, updatedSessionActions={action_id: {
        "completedStatus": "SUCCEEDED", "processExitCode": 0, "startedAt": started, "endedAt": ended,
        "progressPercent": 100.0}})
    done = _until(action, lambda a: a["status"] not in _LIVE_ACTION, "the action completed", 60)
    assert done["status"] == "SUCCEEDED", f"a completion report with endedAt should succeed the action, got {done['status']!r}"
    assert done.get("processExitCode") == 0, f"the recorded exit code is {done.get('processExitCode')!r}, expected 0"


def _refusal(call) -> dict:
    """The error ``call()`` answers with; an answer that succeeds raises, naming its members."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the request should have been refused, it returned {sorted(answer)!r}")


def _quiet(undo, *absent: str):
    """A cleanup for ``undo``; only ``absent`` codes, the resource already gone, are tolerated."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _patient(call, *busy: str):
    """``call()`` repeated with growing pauses, at most eight times, while it answers a ``busy`` code."""
    pause = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in busy or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 1.7, 20.0)
    raise AssertionError("unreachable")


def _until(read, ready, what: str, cap_s: float):
    """``read()`` until ``ready`` holds on its answer; past ``cap_s`` seconds, fail quoting the last one."""
    stop = time.monotonic() + cap_s
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still not so after {cap_s:.0f}s, last answer {seen!r}")
        time.sleep(2)


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _estate(ctx, dl):
    """A farm with a role-less queue served by an ACTIVE customer-managed fleet, and a STARTED worker."""
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_quiet(lambda: _patient(lambda: dl.delete_farm(farmId=farm), "ConflictException"),
                          "ResourceNotFoundException"))
    ctx.on_cleanup(_log_sweep(ctx.client("logs"), f"/aws/deadline/{farm}/"))

    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dl-worker-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnEquals": {"aws:SourceArn": f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}"}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_WORKER_POLICY,
                        PolicyDocument=_worker_policy_document(ctx))
    ctx.on_cleanup(_quiet(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_WORKER_POLICY), "NoSuchEntity"))

    # A just-created role is retried until IAM lets Deadline Cloud see it.
    fleet = _patient(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn, maxWorkerCount=1,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1, "max": 4}, "memoryMiB": {"min": 1024, "max": 8192},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
        tags=_LABEL), "ValidationException", "AccessDeniedException")["fleetId"]

    def drop_fleet() -> None:
        _patient(lambda: dl.delete_fleet(farmId=farm, fleetId=fleet), "ConflictException")
        _until(lambda: _absent(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), bool, "fleet deleted", 180)

    ctx.on_cleanup(_quiet(drop_fleet, "ResourceNotFoundException"))
    state = _until(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)["status"],
                   lambda s: s != "CREATE_IN_PROGRESS", "fleet settled", 150)
    assert state == "ACTIVE", f"the fleet settled as {state!r}, not ACTIVE"

    queue = dl.create_queue(farmId=farm, displayName=ctx.unique_name("sim2real-queue-"),
                            jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABEL)["queueId"]

    def drop_queue() -> None:
        _patient(lambda: dl.delete_queue(farmId=farm, queueId=queue), "ConflictException")
        _until(lambda: _absent(lambda: dl.get_queue(farmId=farm, queueId=queue)), bool, "queue deleted", 120)

    ctx.on_cleanup(_quiet(drop_queue, "ResourceNotFoundException"))

    dl.create_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    def unbind() -> None:
        _patient(lambda: dl.update_queue_fleet_association(
            farmId=farm, queueId=queue, fleetId=fleet, status="STOP_SCHEDULING_AND_CANCEL_TASKS"), "ConflictException")
        _until(lambda: dl.get_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)["status"],
               lambda s: s == "STOPPED", "association stopped", 120)
        dl.delete_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    ctx.on_cleanup(_quiet(unbind, "ResourceNotFoundException"))

    worker = dl.create_worker(farmId=farm, fleetId=fleet, tags=_LABEL)["workerId"]

    def retire() -> None:
        if dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)["status"] != "CREATED":
            _patient(lambda: dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED",
                                              capabilities=_HOST), "ConflictException")
            _until(lambda: dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)["status"],
                   lambda s: s == "STOPPED", "worker stopped", 90)
        dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker)

    ctx.on_cleanup(_quiet(retire, "ResourceNotFoundException"))
    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST)
    return farm, fleet, queue, worker


def _assigned_action(ctx, dl, farm: str, fleet: str, queue: str, worker: str) -> tuple[str, str]:
    """A one-task job on the queue and the session action the worker's schedule assigns for it."""
    template = {"specificationVersion": "jobtemplate-2023-09", "name": "sim2real-one-frame",
                "steps": [{"name": "frame", "script": {"actions": {"onRun": {"command": "true"}}}}]}
    job = dl.create_job(farmId=farm, queueId=queue, template=json.dumps(template), templateType="JSON",
                        priority=50)["jobId"]
    seen = _until(lambda: dl.get_job(farmId=farm, queueId=queue, jobId=job),
                  lambda j: j["lifecycleStatus"] != "CREATE_IN_PROGRESS" and j["taskRunStatus"] != "PENDING",
                  "job evaluated", 120)
    if seen["taskRunStatus"] == "NOT_COMPATIBLE":
        # A job evaluated before the new association reached the scheduler is requeued once.
        dl.update_job(farmId=farm, queueId=queue, jobId=job, targetTaskRunStatus="READY")
    sessions = _until(lambda: _patient(lambda: dl.update_worker_schedule(
        farmId=farm, fleetId=fleet, workerId=worker), "ConflictException")["assignedSessions"],
        bool, "a session assigned to the worker", 150)
    actions = [a["sessionActionId"] for s in sessions.values() for a in s["sessionActions"]]
    assert len(actions) == 1, f"one task should yield one assigned action, got {len(actions)}"
    action_id = actions[0]

    def settle() -> None:
        status = dl.get_session_action(farmId=farm, queueId=queue, jobId=job, sessionActionId=action_id)["status"]
        if status in _LIVE_ACTION:
            now = datetime.datetime.now(datetime.timezone.utc)
            _patient(lambda: dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker,
                                                       updatedSessionActions={action_id: {
                                                           "completedStatus": "SUCCEEDED", "processExitCode": 0,
                                                           "startedAt": now, "endedAt": now}}),
                     "ConflictException")

    ctx.on_cleanup(_quiet(settle, "ResourceNotFoundException"))
    return job, action_id


def _log_sweep(logs, prefix: str):
    """A cleanup deleting the farm's log groups until two reads in a row find none."""

    def go() -> None:
        clear = 0
        for _ in range(20):
            names = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            clear = clear + 1 if not names else 0
            if clear == 2:
                return
            for name in names:
                _quiet(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"log groups under {prefix} keep reappearing")

    return go


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
