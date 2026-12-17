"""batch-get-job-entity-refuses-a-real-step-addressed-through-the-wrong-job."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-job-entity-refuses-a-real-step-addressed-through-the-wrong-job"
GROUP = "worker-data-plane"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_HOST = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0}, {"name": "amount.worker.memory", "value": 2048.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}
_ID = {"job": r"job-[0-9a-f]{32}", "step": r"step-[0-9a-f]{32}"}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker's batch returns its assigned step, but a step that exists only in another job is refused
    per entry when named under the assigned job, while GetStep still serves it under its own job.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/APIReference/API_BatchGetJobEntity.html
    """
    dl = ctx.client("deadline")
    farm = _make_farm(ctx, dl)
    fleet = _make_fleet(ctx, dl, farm)
    home = _make_queue(ctx, dl, farm)
    _serve(ctx, dl, farm, home, fleet)
    away = _make_queue(ctx, dl, farm)
    worker = _make_worker(ctx, dl, farm, fleet)

    mine = _submit(dl, farm, home, "home-step", requeue=True)
    assert mine["taskRunStatus"] == "READY", f"the served job settled at {mine['taskRunStatus']!r}, not READY"
    other = _submit(dl, farm, away, "away-step", requeue=False)
    mine_id, other_id = mine["jobId"], other["jobId"]
    mine_step = _only_step(dl, farm, home, mine_id, "home-step")
    other_step = _only_step(dl, farm, away, other_id, "away-step")

    held = _until(lambda: _sched(dl, farm, fleet, worker), lambda s: bool(s["assignedSessions"]),
                  "the worker holding a session", limit_s=150)
    sessions = list(held["assignedSessions"].values())
    assert [s["jobId"] == mine_id for s in sessions] == [True], (
        f"one session for the served job expected, got {len(sessions)} matching {[s['jobId'] == mine_id for s in sessions]!r}"
    )
    ctx.on_cleanup(_complete(dl, farm, fleet, worker, sessions[0]["sessionActions"]))

    real = dl.get_step(farmId=farm, queueId=away, jobId=other_id, stepId=other_step)
    assert (real["stepId"], real["name"]) == (other_step, "away-step"), (
        f"GetStep serves the other job's step under its own job, got {(real['stepId'] == other_step, real['name'])!r}"
    )

    answer = dl.batch_get_job_entity(farmId=farm, fleetId=fleet, workerId=worker, identifiers=[
        {"stepDetails": {"jobId": mine_id, "stepId": mine_step}},
        {"stepDetails": {"jobId": mine_id, "stepId": other_step}},
        {"stepDetails": {"jobId": other_id, "stepId": other_step}},
    ])
    served = [e["stepDetails"] for e in answer["entities"]]
    assert [(d["jobId"], d["stepId"]) == (mine_id, mine_step) for d in served] == [True], (
        f"only the assigned step comes back, got {len(served)} entities matching "
        f"{[(d.get('jobId') == mine_id, d.get('stepId') == mine_step) for d in served]!r}"
    )
    assert served[0]["template"]["name"] == "home-step", f"the step entity is {served[0]['template'].get('name')!r}"

    errors = answer["errors"]
    assert [list(e) for e in errors] == [["stepDetails"], ["stepDetails"]], (
        f"each misaddressed entry is one stepDetails error, got kinds {[list(e) for e in errors]!r}"
    )
    by_job = {e["stepDetails"]["jobId"]: e["stepDetails"] for e in errors}
    assert sorted(by_job) == sorted([mine_id, other_id]), "each error must name the job its entry was asked under"
    crossed = by_job[mine_id]
    assert crossed["stepId"] == other_step, "the error under the assigned job names the other job's step"
    assert (crossed["code"], crossed["message"]) == (
        "ResourceNotFoundException", f"Resource of type step with id {other_step} does not exist."
    ), f"a step of another job named under the assigned job: {(crossed['code'], crossed['message'])!r}"
    unheld = by_job[other_id]
    assert unheld["stepId"] == other_step, "the error under the unassigned job names the step it was asked for"
    assert (unheld["code"], unheld["message"]) == (
        "ResourceNotFoundException", f"Resource of type job with id {other_id} does not exist."
    ), f"the same step under its own unassigned job: {(unheld['code'], unheld['message'])!r}"


def _complete(dl, farm: str, fleet: str, worker: str, actions: list):
    """Cleanup that reports each assigned action finished, so the worker's session can close."""

    def finish() -> None:
        at = datetime.datetime.now(datetime.timezone.utc)
        report = {a["sessionActionId"]: {"completedStatus": "SUCCEEDED", "processExitCode": 0, "startedAt": at,
                                         "endedAt": at, "progressPercent": 100.0} for a in actions}
        _sched(dl, farm, fleet, worker, updatedSessionActions=report)

    return finish


def _only_step(dl, farm: str, queue: str, job: str, name: str) -> str:
    """The id of the job's single step, shape-checked."""
    steps = dl.list_steps(farmId=farm, queueId=queue, jobId=job)["steps"]
    assert [s["name"] for s in steps] == [name], f"expected the one step {name!r}, got {[s['name'] for s in steps]!r}"
    step = steps[0]["stepId"]
    assert re.fullmatch(_ID["step"], step), f"ListSteps answered a stepId of length {len(step)} not shaped step-<32 hex>"
    return step


def _submit(dl, farm: str, queue: str, step: str, *, requeue: bool) -> dict:
    """A one-step echo job; a served job judged before the association took hold is requeued until READY."""
    body = {"specificationVersion": "jobtemplate-2023-09", "name": f"sim2real-{step}",
            "steps": [{"name": step, "script": {"actions": {"onRun": {"command": "echo", "args": [step]}}}}]}
    job = dl.create_job(farmId=farm, queueId=queue, template=json.dumps(body), templateType="JSON",
                        priority=50)["jobId"]
    assert re.fullmatch(_ID["job"], job), f"CreateJob answered a jobId of length {len(job)} not shaped job-<32 hex>"

    def read():
        return dl.get_job(farmId=farm, queueId=queue, jobId=job)

    seen = _until(read, lambda j: j["lifecycleStatus"] not in ("CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS")
                  and j["taskRunStatus"] != "PENDING", "the job evaluated", limit_s=120)
    assert seen["lifecycleStatus"] in ("CREATE_COMPLETE", "UPDATE_SUCCEEDED"), (
        f"the job settled at {seen['lifecycleStatus']!r}"
    )
    tries = 0
    while requeue and seen["taskRunStatus"] == "NOT_COMPATIBLE" and tries < 5:
        tries += 1
        dl.update_job(farmId=farm, queueId=queue, jobId=job, targetTaskRunStatus="READY")
        seen = _until(read, lambda j: j["taskRunStatus"] in ("READY", "NOT_COMPATIBLE"), "the job requeued",
                      limit_s=40)
    return seen


# ----- the farm, fleet, queues and worker the batch runs against -----


def _quiet(undo, *missing: str):
    """Wrap ``undo`` as a cleanup that treats only ``missing`` codes as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _patient(call, *, wait_on: tuple[str, ...], stop_on: tuple[str, ...] = ()):
    """``call()`` retried at most eight times with growing pauses while it answers one of ``wait_on``."""
    pause = 1.5
    for left in range(7, -1, -1):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in stop_on:
                return None
            if code not in wait_on or left == 0:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    return None


def _until(read, ready, what: str, *, limit_s: float, step_s: float = 2.0):
    """Read until ``ready`` holds; raise quoting the last read once ``limit_s`` passes."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not observed within {limit_s:.0f}s; last read {value!r}")
        time.sleep(step_s)


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _sched(dl, farm: str, fleet: str, worker: str, **extra) -> dict:
    """UpdateWorkerSchedule, waited through the ConflictException it answers while the farm settles."""
    return _patient(lambda: dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker, **extra),
                    wait_on=("ConflictException",))


def _drop_farm_logs(ctx, farm: str):
    """Cleanup removing the log groups the service opened under the farm's prefix."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm}/"

    def drop() -> None:
        empty = 0
        for _ in range(20):
            found = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            empty = empty + 1 if not found else 0
            if empty >= 2:
                return
            for group in found:
                _quiet(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"{len(found)} log group(s) under the farm prefix kept coming back")

    return drop


def _make_farm(ctx, dl) -> str:
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_quiet(lambda: _patient(lambda: dl.delete_farm(farmId=farm), wait_on=("ConflictException",)),
                          "ResourceNotFoundException"))
    ctx.on_cleanup(_drop_farm_logs(ctx, farm))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm), f"CreateFarm answered a farmId of length {len(farm)}"
    return farm


def _fleet_role(ctx, farm: str) -> str:
    """A role only Deadline Cloud's credentials service may assume, for this farm, writing its own logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dlrole-")
    farm_arn = f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}, "ArnEquals": {"aws:SourceArn": farm_arn}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["deadline:AssumeFleetRoleForWorker", "deadline:UpdateWorker",
                                       "deadline:UpdateWorkerSchedule", "deadline:BatchGetJobEntity",
                                       "deadline:AssumeQueueRoleForWorker"],
         "Resource": f"{farm_arn}/*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:GetLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/deadline/{farm}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="worker", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_quiet(lambda: iam.delete_role_policy(RoleName=name, PolicyName="worker"), "NoSuchEntity"))
    return arn


def _make_fleet(ctx, dl, farm: str) -> str:
    """An ACTIVE customer-managed fleet with room for one Linux x86_64 worker."""
    role = _fleet_role(ctx, farm)
    shape = {"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
        "vCpuCount": {"min": 1, "max": 8}, "memoryMiB": {"min": 512, "max": 16384},
        "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}}
    fleet = _patient(lambda: dl.create_fleet(farmId=farm, displayName=ctx.unique_name("sim2real-fleet-"),
                                             roleArn=role, maxWorkerCount=1, configuration=shape, tags=_LABEL),
                     wait_on=("ValidationException", "AccessDeniedException"))["fleetId"]

    def drop() -> None:
        _patient(lambda: dl.delete_fleet(farmId=farm, fleetId=fleet), wait_on=("ConflictException",))
        _until(lambda: _absent(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), bool, "the fleet gone",
               limit_s=180)

    ctx.on_cleanup(_quiet(drop, "ResourceNotFoundException"))
    assert re.fullmatch(r"fleet-[0-9a-f]{32}", fleet), f"CreateFleet answered a fleetId of length {len(fleet)}"
    got = _until(lambda: dl.get_fleet(farmId=farm, fleetId=fleet), lambda f: f["status"] != "CREATE_IN_PROGRESS",
                 "the fleet created", limit_s=120)
    assert got["status"] == "ACTIVE", f"the fleet settled at {got['status']!r}, not ACTIVE"
    return fleet


def _make_queue(ctx, dl, farm: str) -> str:
    queue = dl.create_queue(farmId=farm, displayName=ctx.unique_name("sim2real-queue-"),
                            jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABEL)["queueId"]

    def drop() -> None:
        _patient(lambda: dl.delete_queue(farmId=farm, queueId=queue), wait_on=("ConflictException",))
        _until(lambda: _absent(lambda: dl.get_queue(farmId=farm, queueId=queue)), bool, "the queue gone",
               limit_s=120)

    ctx.on_cleanup(_quiet(drop, "ResourceNotFoundException"))
    assert re.fullmatch(r"queue-[0-9a-f]{32}", queue), f"CreateQueue answered a queueId of length {len(queue)}"
    return queue


def _serve(ctx, dl, farm: str, queue: str, fleet: str) -> None:
    """Associate the fleet with the queue; cleanup stops scheduling, waits for STOPPED, then deletes it."""
    dl.create_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    def drop() -> None:
        dl.update_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet,
                                          status="STOP_SCHEDULING_AND_CANCEL_TASKS")
        _until(lambda: dl.get_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet),
               lambda a: a["status"] == "STOPPED", "the association stopped", limit_s=120)
        dl.delete_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    ctx.on_cleanup(_quiet(drop, "ResourceNotFoundException"))


def _make_worker(ctx, dl, farm: str, fleet: str) -> str:
    """A worker of the fleet, STARTED with a host inside the fleet's capability range."""
    worker = dl.create_worker(farmId=farm, fleetId=fleet, tags=_LABEL)["workerId"]

    def drop() -> None:
        _patient(lambda: dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED",
                                          capabilities=_HOST),
                 wait_on=("ConflictException",), stop_on=("ResourceNotFoundException",))
        _patient(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker),
                 wait_on=("ConflictException",))

    ctx.on_cleanup(_quiet(drop, "ResourceNotFoundException"))
    assert re.fullmatch(r"worker-[0-9a-f]{32}", worker), f"CreateWorker answered a workerId of length {len(worker)}"
    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST)
    return worker


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
