"""queue-without-a-budget-withholds-its-job-from-a-worker-until-a-budget-covers-it."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-without-a-budget-withholds-its-job-from-a-worker-until-a-budget-covers-it"
GROUP = "queue-scheduling"
SERVICES = ["deadline"]

_BUDGET_S = 900.0
_LABELS = {"sim2real": CHECK}
_WORKER = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0},
                {"name": "amount.worker.memory", "value": 4096.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}
_HOST = {
    "vCpuCount": {"min": 1, "max": 8},
    "memoryMiB": {"min": 512, "max": 16384},
    "osFamily": "LINUX",
    "cpuArchitectureType": "x86_64",
}


def _shaped(value: str, prefix: str) -> str:
    """``value`` once it matches the documented ``<prefix>-`` plus 32 hex characters id shape."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]{{32}}", value), f"a {prefix} id reads {value!r}"
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    left = _BUDGET_S if left is None else left
    return max(5.0, min(want, left - 90.0))


def _until(read, ok, what: str, cap_s: float):
    """Read until ``ok(value)``; raise quoting the last value when ``cap_s`` passes."""
    end = time.monotonic() + cap_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in {cap_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _busy_retry(call, busy: tuple[str, ...], attempts: int = 10):
    """``call()`` retried with backoff while it answers one of the ``busy`` codes."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in busy or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 1.7, 20.0)
    raise AssertionError(f"no answer after {attempts} attempts")


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _status(dl, farm_id: str, queue_id: str) -> str:
    return dl.get_queue(farmId=farm_id, queueId=queue_id)["status"]


def _reap_logs(ctx, farm_id: str):
    """A cleanup removing the log groups Deadline Cloud creates for the farm's queues and fleets."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def reap() -> None:
        quiet = 0
        for _ in range(15):
            names = [g["logGroupName"]
                     for page in logs.get_paginator("describe_log_groups").paginate(
                         logGroupNamePrefix=prefix)
                     for g in page["logGroups"]]
            quiet = 0 if names else quiet + 1
            if quiet >= 2:
                return
            for n in names:
                _teardown(lambda n=n: logs.delete_log_group(logGroupName=n),
                          "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"log groups under {prefix} still present: {names!r}")

    return reap


def _fleet_role(ctx, farm_arn: str, farm_id: str) -> str:
    """A fleet role the credentials service assumes for this farm only, with worker actions on it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dlbud-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "credentials.deadline.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnEquals": {"aws:SourceArn": farm_arn},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "deadline:AssumeFleetRoleForWorker",
                    "deadline:UpdateWorker",
                    "deadline:UpdateWorkerSchedule",
                    "deadline:BatchGetJobEntity",
                    "deadline:AssumeQueueRoleForWorker",
                ],
                "Resource": f"{farm_arn}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:GetLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/deadline/{farm_id}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="fleet-worker", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="fleet-worker"), "NoSuchEntity"))
    return arn


def _queue(ctx, dl, farm_id: str) -> str:
    """A queue that stops scheduling when no budget is configured for it."""
    queue_id = dl.create_queue(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-dlbud-q-"),
        jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABELS,
        defaultBudgetAction="STOP_SCHEDULING_AND_COMPLETE_TASKS",
    )["queueId"]

    def drop(q=queue_id) -> None:
        _busy_retry(lambda: dl.delete_queue(farmId=farm_id, queueId=q), ("ConflictException",))
        _until(lambda: _absent(lambda: dl.get_queue(farmId=farm_id, queueId=q)), bool,
               "queue deleted", 120)

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    _shaped(queue_id, "queue")
    return queue_id


def _template() -> str:
    return json.dumps({
        "specificationVersion": "jobtemplate-2023-09",
        "name": "sim2real-budget-gate",
        "steps": [{"name": "frame", "script": {"actions": {"onRun": {"command": "true"}}}}],
    })


def _schedule(dl, farm_id: str, fleet_id: str, worker_id: str, **report) -> dict:
    """One UpdateWorkerSchedule call, retried while the farm answers ConflictException."""
    return _busy_retry(lambda: dl.update_worker_schedule(
        farmId=farm_id, fleetId=fleet_id, workerId=worker_id, **report), ("ConflictException",))


@tags("axis:negative-delivery", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A served queue whose default budget action stops scheduling reads SCHEDULING_BLOCKED and hands
    a started worker none of its READY job; once a budget covers it the queue reads SCHEDULING and
    the worker is assigned that job, whose reported success completes it.
    """
    dl = ctx.client("deadline")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-dlbud-farm-"),
                             tags=_LABELS)["farmId"]
    ctx.on_cleanup(_teardown(
        lambda: _busy_retry(lambda: dl.delete_farm(farmId=farm_id), ("ConflictException",)),
        "ResourceNotFoundException"))
    ctx.on_cleanup(_reap_logs(ctx, farm_id))
    _shaped(farm_id, "farm")
    farm_arn = f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"
    role_arn = _fleet_role(ctx, farm_arn, farm_id)
    queue_id = _queue(ctx, dl, farm_id)

    # CreateFleet refuses a role IAM has not propagated yet.
    fleet_id = _busy_retry(lambda: dl.create_fleet(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-dlbud-f-"), roleArn=role_arn,
        maxWorkerCount=1,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": _HOST}},
        tags=_LABELS,
    ), ("ValidationException", "AccessDeniedException"))["fleetId"]

    def drop_fleet(f=fleet_id) -> None:
        _busy_retry(lambda: dl.delete_fleet(farmId=farm_id, fleetId=f), ("ConflictException",))
        _until(lambda: _absent(lambda: dl.get_fleet(farmId=farm_id, fleetId=f)), bool,
               "fleet deleted", 180)

    ctx.on_cleanup(_teardown(drop_fleet, "ResourceNotFoundException"))
    _shaped(fleet_id, "fleet")
    fleet = _until(lambda: dl.get_fleet(farmId=farm_id, fleetId=fleet_id),
                   lambda f: f["status"] != "CREATE_IN_PROGRESS", "fleet settled", _cap(ctx, 180))
    assert fleet["status"] == "ACTIVE", f"the fleet settled at {fleet['status']!r}, not ACTIVE"

    queue = dl.get_queue(farmId=farm_id, queueId=queue_id)
    assert queue["defaultBudgetAction"] == "STOP_SCHEDULING_AND_COMPLETE_TASKS", (
        f"defaultBudgetAction read back as {queue['defaultBudgetAction']!r}"
    )

    dl.create_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id)

    def drop_association() -> None:
        dl.update_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id,
                                          status="STOP_SCHEDULING_AND_CANCEL_TASKS")
        _until(lambda: dl.get_queue_fleet_association(
            farmId=farm_id, queueId=queue_id, fleetId=fleet_id)["status"],
            lambda s: s == "STOPPED", "association STOPPED", 180)
        dl.delete_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id)

    ctx.on_cleanup(_teardown(drop_association, "ResourceNotFoundException"))
    _until(lambda: _status(dl, farm_id, queue_id), lambda s: s == "SCHEDULING_BLOCKED",
           "the unbudgeted queue reading SCHEDULING_BLOCKED", _cap(ctx, 180))

    worker_id = dl.create_worker(farmId=farm_id, fleetId=fleet_id, tags=_LABELS)["workerId"]

    def drop_worker(w=worker_id) -> None:
        _busy_retry(lambda: dl.update_worker(farmId=farm_id, fleetId=fleet_id, workerId=w,
                                             status="STOPPED", capabilities=_WORKER),
                    ("ConflictException",))
        _busy_retry(lambda: dl.delete_worker(farmId=farm_id, fleetId=fleet_id, workerId=w),
                    ("ConflictException",))

    ctx.on_cleanup(_teardown(drop_worker, "ResourceNotFoundException"))
    _shaped(worker_id, "worker")
    dl.update_worker(farmId=farm_id, fleetId=fleet_id, workerId=worker_id, status="STARTED",
                     capabilities=_WORKER)

    job_id = dl.create_job(farmId=farm_id, queueId=queue_id, template=_template(),
                           templateType="JSON", priority=50)["jobId"]

    def get_job():
        return dl.get_job(farmId=farm_id, queueId=queue_id, jobId=job_id)

    def cancel_job(j=job_id) -> None:
        if get_job()["taskRunStatus"] not in ("SUCCEEDED", "CANCELED", "FAILED"):
            dl.update_job(farmId=farm_id, queueId=queue_id, jobId=j, targetTaskRunStatus="CANCELED")

    ctx.on_cleanup(_teardown(cancel_job, "ResourceNotFoundException"))
    _shaped(job_id, "job")
    job = _until(get_job, lambda j: j["lifecycleStatus"] != "CREATE_IN_PROGRESS"
                 and j.get("taskRunStatus", "PENDING") != "PENDING", "job evaluated", _cap(ctx, 120))
    # A job evaluated before the new association reaches the scheduler is NOT_COMPATIBLE until requeued.
    for _ in range(6):
        if job["taskRunStatus"] != "NOT_COMPATIBLE":
            break
        dl.update_job(farmId=farm_id, queueId=queue_id, jobId=job_id, targetTaskRunStatus="READY")
        time.sleep(2)
        job = _until(get_job, lambda j: j["taskRunStatus"] != "PENDING", "requeued job", 60)
    assert job["taskRunStatus"] == "READY", f"the job reads {job['taskRunStatus']!r}, not READY"

    # The worker polls its schedule while the queue is blocked; it must be handed nothing.
    held = []
    end = time.monotonic() + 40.0
    while time.monotonic() < end:
        held.append(_schedule(dl, farm_id, fleet_id, worker_id)["assignedSessions"])
        time.sleep(2)
    assigned = [s for s in held if s]
    assert held and not assigned, f"the blocked queue handed the worker sessions: {assigned!r}"
    assert get_job()["taskRunStatus"] == "READY", "the withheld job left READY"
    assert _status(dl, farm_id, queue_id) == "SCHEDULING_BLOCKED", "the queue unblocked by itself"

    now = datetime.now(timezone.utc)
    budget_id = dl.create_budget(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-dlbud-b-"),
        usageTrackingResource={"queueId": queue_id}, approximateDollarLimit=5.0, actions=[],
        schedule={"fixed": {"startTime": now, "endTime": now + timedelta(days=30)}},
    )["budgetId"]
    ctx.on_cleanup(_teardown(lambda b=budget_id: dl.delete_budget(farmId=farm_id, budgetId=b),
                             "ResourceNotFoundException"))
    _shaped(budget_id, "budget")

    _until(lambda: _status(dl, farm_id, queue_id), lambda s: s == "SCHEDULING",
           "the budgeted queue reading SCHEDULING", _cap(ctx, 180))
    schedule = _until(lambda: _schedule(dl, farm_id, fleet_id, worker_id),
                      lambda s: bool(s["assignedSessions"]), "a session assigned to the worker",
                      _cap(ctx, 180))
    sessions = schedule["assignedSessions"]
    assert [(s["queueId"], s["jobId"]) for s in sessions.values()] == [(queue_id, job_id)], (
        f"expected one session for the withheld job, got {len(sessions)} session(s)"
    )
    actions = next(iter(sessions.values()))["sessionActions"]
    assert any("taskRun" in a["definition"] for a in actions), (
        f"the assigned session runs no task: {[sorted(a['definition']) for a in actions]!r}"
    )

    began = datetime.now(timezone.utc)
    _schedule(dl, farm_id, fleet_id, worker_id, updatedSessionActions={
        a["sessionActionId"]: {"completedStatus": "SUCCEEDED", "processExitCode": 0,
                               "startedAt": began, "endedAt": began + timedelta(seconds=1),
                               "progressPercent": 100.0}
        for a in actions
    })
    done = _until(get_job, lambda j: j["taskRunStatus"] == "SUCCEEDED", "the job SUCCEEDED",
                  _cap(ctx, 120))
    counts = {k: v for k, v in done.get("taskRunStatusCounts", {}).items() if v}
    assert counts == {"SUCCEEDED": 1}, f"the job's task counts are {counts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
