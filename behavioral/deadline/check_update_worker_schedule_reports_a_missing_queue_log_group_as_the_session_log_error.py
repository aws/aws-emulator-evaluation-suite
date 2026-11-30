"""update-worker-schedule-reports-a-missing-queue-log-group-as-the-session-log-error."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-worker-schedule-reports-a-missing-queue-log-group-as-the-session-log-error"
GROUP = "worker-data-plane"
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



def _queue(ctx, dl, farm: str, fleet: str) -> str:
    """A queue the fleet serves through an association that is stopped and removed at cleanup."""
    queue = dl.create_queue(farmId=farm, displayName=ctx.unique_name("sim2real-queue-"),
                            jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABEL)["queueId"]

    def drop_queue() -> None:
        _backoff(lambda: dl.delete_queue(farmId=farm, queueId=queue), "ConflictException")
        _await(ctx, lambda: _missing(lambda: dl.get_queue(farmId=farm, queueId=queue)), bool, "the queue's deletion")

    ctx.on_cleanup(_ignoring(drop_queue, "ResourceNotFoundException"))
    dl.create_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    def drop_association() -> None:
        dl.update_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet,
                                          status="STOP_SCHEDULING_AND_CANCEL_TASKS")
        _await(ctx, lambda: dl.get_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)["status"],
               lambda s: s == "STOPPED", "the association's stop")
        dl.delete_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    ctx.on_cleanup(_ignoring(drop_association, "ResourceNotFoundException"))
    return queue


def _submit(ctx, dl, farm: str, queue: str, frame: str) -> str:
    """A one-task job, READY for the queue's fleet."""
    template = json.dumps({
        "specificationVersion": "jobtemplate-2023-09", "name": f"sim2real-frame-{frame}",
        "steps": [{"name": "frame", "script": {"actions": {"onRun": {"command": "echo", "args": [frame]}}}}],
    })
    job = dl.create_job(farmId=farm, queueId=queue, template=template, templateType="JSON", priority=50)["jobId"]
    state = _await(ctx, lambda: dl.get_job(farmId=farm, queueId=queue, jobId=job),
                   lambda j: j["lifecycleStatus"] != "CREATE_IN_PROGRESS" and j["taskRunStatus"] != "PENDING",
                   "the job's evaluation")["taskRunStatus"]
    # A job evaluated before the new association reached the scheduler is NOT_COMPATIBLE until requeued.
    for _ in range(5):
        if state != "NOT_COMPATIBLE":
            break
        dl.update_job(farmId=farm, queueId=queue, jobId=job, targetTaskRunStatus="READY")
        state = _await(ctx, lambda: dl.get_job(farmId=farm, queueId=queue, jobId=job)["taskRunStatus"],
                       lambda s: s != "PENDING", "the requeued job's evaluation", cap_s=30)
    assert state == "READY", f"the job for frame {frame} is {state!r}, expected READY"
    return job


def _session_for(ctx, dl, farm: str, fleet: str, worker: str, job: str) -> tuple[str, dict]:
    """The session the worker's schedule assigns for ``job``, its actions then reported SUCCEEDED."""
    def poll():
        return _backoff(lambda: dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker),
                        "ValidationException", "ConflictException")

    plan = _await(ctx, poll, lambda p: any(s["jobId"] == job for s in p["assignedSessions"].values()),
                  "a session for the job", cap_s=150)
    session_id, session = next((k, s) for k, s in plan["assignedSessions"].items() if s["jobId"] == job)
    now = time.time()
    done = {a["sessionActionId"]: {"completedStatus": "SUCCEEDED", "processExitCode": 0, "startedAt": now,
                                   "endedAt": now, "progressPercent": 100.0} for a in session["sessionActions"]}
    dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker, updatedSessionActions=done)
    return session_id, session["logConfiguration"]


def _groups(logs, name: str) -> list:
    return [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=name) for g in page["logGroups"] if g["logGroupName"] == name]


def _streams(logs, group: str, prefix: str) -> list:
    return [s["logStreamName"] for page in logs.get_paginator("describe_log_streams").paginate(
        logGroupName=group, logStreamNamePrefix=prefix) for s in page["logStreams"]]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A session's log configuration names a stream created in the queue's log group; with that group
    deleted, the next session reports error ResourceNotFoundException and no stream until it is back."""
    dl = ctx.client("deadline")
    logs = ctx.client("logs")
    farm, role_arn = _farm(ctx, dl)
    fleet = _fleet(ctx, dl, farm, role_arn)
    queue = _queue(ctx, dl, farm, fleet)
    group = f"/aws/deadline/{farm}/{queue}"
    worker = _worker(ctx, dl, farm, fleet)
    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST)

    first_id, first = _session_for(ctx, dl, farm, fleet, worker, _submit(ctx, dl, farm, queue, "1"))
    assert first == {"logDriver": "awslogs", "options": {"logGroupName": group, "logStreamName": first_id},
                     "parameters": {}}, f"the first session's log configuration is {first!r}"
    assert _streams(logs, group, first_id) == [first_id], "the first session's log stream was not created"

    logs.delete_log_group(logGroupName=group)
    assert _groups(logs, group) == [], "the queue's log group is still listed after its deletion"

    second_id, second = _session_for(ctx, dl, farm, fleet, worker, _submit(ctx, dl, farm, queue, "2"))
    assert second == {"logDriver": "awslogs", "options": {"logGroupName": group}, "parameters": {},
                      "error": "ResourceNotFoundException"}, (
        f"a session whose queue log group is gone reported {second!r}"
    )
    assert _groups(logs, group) == [], "assigning a session recreated the deleted log group"

    logs.create_log_group(logGroupName=group, tags=_LABEL)
    third_id, third = _session_for(ctx, dl, farm, fleet, worker, _submit(ctx, dl, farm, queue, "3"))
    assert third_id not in (first_id, second_id), "the third job reused an earlier session"
    assert third == {"logDriver": "awslogs", "options": {"logGroupName": group, "logStreamName": third_id},
                     "parameters": {}}, f"with the log group restored a session reported {third!r}"
    assert _streams(logs, group, third_id) == [third_id], "the restored group holds no stream for the session"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
