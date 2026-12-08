"""list-sessions-for-worker-lists-the-session-scheduled-onto-that-worker-only."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sessions-for-worker-lists-the-session-scheduled-onto-that-worker-only"
GROUP = "worker-sessions"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_SESSION_ID = re.compile(r"^session-[0-9a-f]{32}$")
_HOST = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0}, {"name": "amount.worker.memory", "value": 2048.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}
_TEMPLATE = json.dumps({
    "specificationVersion": "jobtemplate-2023-09",
    "name": "single-frame",
    "steps": [{"name": "frame", "script": {"actions": {"onRun": {"command": "printf", "args": ["1"]}}}}],
})


def _ignore_missing(undo, *gone: str):
    """Cleanup wrapper: only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _until(ctx, read, ok, label: str, *, wait_s: float, pause_s: float = 2.0, floor_s: float = 10.0):
    """Re-read until ``ok`` holds, within the check's remaining time but at least ``floor_s``; raise with the last read."""
    stop = time.monotonic() + max(floor_s, min(wait_s, ctx.time_left() - 90.0))
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} did not happen; last read {seen!r}")
        time.sleep(pause_s)


def _while_busy(call, busy: tuple[str, ...], *, tries: int = 10):
    """``call()`` retried with exponential backoff while the service answers one of ``busy``."""
    pause = 2.0
    for attempt in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in busy or attempt == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _sessions_of(dl, farm_id: str, fleet_id: str, worker_id: str) -> list:
    out, token = [], None
    while True:
        page = dl.list_sessions_for_worker(farmId=farm_id, fleetId=fleet_id, workerId=worker_id,
                                           **({"nextToken": token} if token else {}))
        out += page["sessions"]
        token = page.get("nextToken")
        if not token:
            return out


def _fleet_role(ctx, farm_id: str, fleets: list) -> str:
    """A role only Deadline Cloud's credential service may assume, for this farm, with an inline worker policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dl-wkr-")
    farm_arn = f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}, "ArnEquals": {"aws:SourceArn": farm_arn}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    dl = ctx.client("deadline")

    def drop_role() -> None:
        # The fleet keeps using its role until it is gone, so the role outlives every fleet made with it.
        for fid in fleets:
            if not _absent(lambda fid=fid: dl.get_fleet(farmId=farm_id, fleetId=fid)):
                raise AssertionError(f"role {name} kept: fleet {fid} still exists")
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_ignore_missing(drop_role, "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["deadline:AssumeFleetRoleForWorker", "deadline:UpdateWorker", "deadline:UpdateWorkerSchedule",
                    "deadline:BatchGetJobEntity", "deadline:AssumeQueueRoleForWorker"],
         "Resource": f"arn:aws:deadline:{ctx.region}:{ctx.account}:*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:GetLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/deadline/{farm_id}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="fleet-worker", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role_policy(RoleName=name, PolicyName="fleet-worker"),
                                   "NoSuchEntity"))
    return arn


def _reap_farm_log_groups(ctx, farm_id: str):
    """Cleanup deleting the log groups Deadline Cloud created under the farm, until two reads find none."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def reap() -> None:
        empty_reads, names = 0, []
        for _ in range(15):
            names = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            empty_reads = empty_reads + 1 if not names else 0
            if empty_reads >= 2:
                return
            for n in names:
                _ignore_missing(lambda n=n: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"log groups under {prefix} still present: {names!r}")

    return reap


def _worker(ctx, dl, farm_id: str, fleet_id: str) -> str:
    """A worker of the fleet, STARTED with host capabilities inside the fleet's range."""
    worker_id = dl.create_worker(farmId=farm_id, fleetId=fleet_id, tags=_LABEL)["workerId"]

    def retire(wid=worker_id) -> None:
        if not _absent(lambda: dl.get_worker(farmId=farm_id, fleetId=fleet_id, workerId=wid)):
            _while_busy(lambda: dl.update_worker(farmId=farm_id, fleetId=fleet_id, workerId=wid,
                                                 status="STOPPED", capabilities=_HOST), ("ConflictException",))
        _while_busy(lambda: dl.delete_worker(farmId=farm_id, fleetId=fleet_id, workerId=wid), ("ConflictException",))

    ctx.on_cleanup(_ignore_missing(retire, "ResourceNotFoundException"))
    dl.update_worker(farmId=farm_id, fleetId=fleet_id, workerId=worker_id, status="STARTED", capabilities=_HOST)
    return worker_id


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListSessionsForWorker is empty for a fresh worker, then lists the one session the scheduler
    assigned to it with that session's job and queue, while another worker of the fleet lists none."""
    dl = ctx.client("deadline")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_ignore_missing(
        lambda: _while_busy(lambda: dl.delete_farm(farmId=farm_id), ("ConflictException",)),
        "ResourceNotFoundException"))
    ctx.on_cleanup(_reap_farm_log_groups(ctx, farm_id))
    fleets: list = []
    role_arn = _fleet_role(ctx, farm_id, fleets)

    queue_id = dl.create_queue(farmId=farm_id, displayName=ctx.unique_name("sim2real-queue-"),
                               jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABEL)["queueId"]

    def drop_queue() -> None:
        _while_busy(lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id), ("ConflictException",))
        _until(ctx, lambda: _absent(lambda: dl.get_queue(farmId=farm_id, queueId=queue_id)), bool,
               "queue deletion", wait_s=120, floor_s=120)

    ctx.on_cleanup(_ignore_missing(drop_queue, "ResourceNotFoundException"))

    # A just-created role is not yet assumable; CreateFleet refuses it until IAM has propagated it.
    fleet_id = _while_busy(lambda: dl.create_fleet(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn,
        minWorkerCount=0, maxWorkerCount=2, tags=_LABEL,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1, "max": 4}, "memoryMiB": {"min": 1024, "max": 4096},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
    ), ("ValidationException", "AccessDeniedException"))["fleetId"]
    fleets.append(fleet_id)

    def drop_fleet() -> None:
        _while_busy(lambda: dl.delete_fleet(farmId=farm_id, fleetId=fleet_id), ("ConflictException",))
        _until(ctx, lambda: _absent(lambda: dl.get_fleet(farmId=farm_id, fleetId=fleet_id)), bool,
               "fleet deletion", wait_s=240, floor_s=240)

    ctx.on_cleanup(_ignore_missing(drop_fleet, "ResourceNotFoundException"))
    fleet = _until(ctx, lambda: dl.get_fleet(farmId=farm_id, fleetId=fleet_id),
                   lambda f: f["status"] != "CREATE_IN_PROGRESS", "fleet creation", wait_s=120)
    assert fleet["status"] == "ACTIVE", f"the fleet settled as {fleet['status']!r}, not ACTIVE"

    dl.create_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id)

    def drop_association() -> None:
        dl.update_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id,
                                          status="STOP_SCHEDULING_AND_CANCEL_TASKS")
        _until(ctx, lambda: dl.get_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id),
               lambda a: a["status"] == "STOPPED", "association stop", wait_s=120, floor_s=120)
        dl.delete_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id)

    ctx.on_cleanup(_ignore_missing(drop_association, "ResourceNotFoundException"))

    busy_worker = _worker(ctx, dl, farm_id, fleet_id)
    idle_worker = _worker(ctx, dl, farm_id, fleet_id)
    fresh = _sessions_of(dl, farm_id, fleet_id, busy_worker)
    assert fresh == [], f"a worker that was never scheduled lists sessions {fresh!r}"

    job_id = dl.create_job(farmId=farm_id, queueId=queue_id, template=_TEMPLATE, templateType="JSON",
                           priority=60, tags=_LABEL)["jobId"]
    job = _until(ctx, lambda: dl.get_job(farmId=farm_id, queueId=queue_id, jobId=job_id),
                 lambda j: j.get("taskRunStatus") in ("READY", "NOT_COMPATIBLE"), "job evaluation", wait_s=120)
    # A job evaluated before the new association reached the scheduler stays NOT_COMPATIBLE until requeued.
    for _ in range(5):
        if job["taskRunStatus"] == "READY":
            break
        _while_busy(lambda: dl.update_job(farmId=farm_id, queueId=queue_id, jobId=job_id,
                                          targetTaskRunStatus="READY"), ("ConflictException",))
        job = _until(ctx, lambda: dl.get_job(farmId=farm_id, queueId=queue_id, jobId=job_id),
                     lambda j: j.get("taskRunStatus") in ("READY", "NOT_COMPATIBLE"), "job requeue", wait_s=30)
    assert job["taskRunStatus"] == "READY", f"a job on a served queue stayed {job['taskRunStatus']!r}"

    def schedule(**report):
        return _while_busy(lambda: dl.update_worker_schedule(
            farmId=farm_id, fleetId=fleet_id, workerId=busy_worker, **report), ("ConflictException",))

    plan = _until(ctx, schedule, lambda s: bool(s["assignedSessions"]), "a session assignment",
                  wait_s=150, pause_s=2.0)
    assert len(plan["assignedSessions"]) == 1, f"one one-task job yields one session, got {plan['assignedSessions']!r}"
    session_id, assigned = next(iter(plan["assignedSessions"].items()))
    assert _SESSION_ID.match(session_id), f"session id {session_id!r} is not session-<32 hex>"

    listed = _until(ctx, lambda: _sessions_of(dl, farm_id, fleet_id, busy_worker),
                    lambda ss: any(s["sessionId"] == session_id for s in ss), "the session listing", wait_s=60)
    assert [s["sessionId"] for s in listed] == [session_id], (
        f"the worker should list exactly its one assigned session, got {listed!r}"
    )
    summary = listed[0]
    assert (summary["jobId"], summary["queueId"]) == (job_id, queue_id) == (assigned["jobId"], assigned["queueId"]), (
        f"the listed session names job {summary['jobId']!r} queue {summary['queueId']!r}, "
        f"expected {job_id!r} {queue_id!r}"
    )
    assert summary["lifecycleStatus"] in ("STARTED", "UPDATE_IN_PROGRESS", "UPDATE_SUCCEEDED"), (
        f"a session the worker has not ended lists as {summary['lifecycleStatus']!r}, not an active state"
    )

    other = _sessions_of(dl, farm_id, fleet_id, idle_worker)
    assert other == [], f"a worker the session was never assigned to lists {other!r}"

    by_job = dl.list_sessions(farmId=farm_id, queueId=queue_id, jobId=job_id)["sessions"]
    assert [(s["sessionId"], s["workerId"], s["fleetId"]) for s in by_job] == [(session_id, busy_worker, fleet_id)], (
        f"the job's own session listing should name the same session, worker and fleet, got {by_job!r}"
    )

    began = datetime.datetime.now(datetime.timezone.utc)
    schedule(updatedSessionActions={
        a["sessionActionId"]: {"completedStatus": "SUCCEEDED", "processExitCode": 0, "startedAt": began,
                               "endedAt": began + datetime.timedelta(seconds=1), "progressPercent": 100.0}
        for a in assigned["sessionActions"]
    })


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
