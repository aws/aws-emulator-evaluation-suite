"""list-sessions-lists-an-assigned-session-and-then-its-end."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sessions-lists-an-assigned-session-and-then-its-end"
GROUP = "sessions"
SERVICES = ["deadline"]

_LABELS = {"sim2real": CHECK}
_SETTLE_WAIT_S = 420.0
_SESSION_ID = re.compile(r"^session-[0-9a-f]{32}$")
_HOST = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0}, {"name": "amount.worker.memory", "value": 2048.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}


def _budget(ctx, want_s: float) -> float:
    """``want_s`` capped by the check's remaining time, keeping a floor for teardown to start."""
    left = ctx.time_left()
    return want_s if left is None else max(15.0, min(want_s, left - 90.0))


def _poll(ctx, read, ok, what: str, want_s: float = _SETTLE_WAIT_S):
    """Read until ``ok`` holds; raise naming the last read when the bounded wait runs out."""
    stop = time.monotonic() + _budget(ctx, want_s)
    pause = 1.0
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not hold; last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _tolerate(undo, *not_found: str):
    """A cleanup running ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _persist(call, busy: tuple[str, ...], attempts: int = 8):
    """``call()`` retried with backoff while it answers a ``busy`` code, at most ``attempts`` times."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in busy or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"no answer after {attempts} attempts")


def _vanished(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _clear_farm_logs(ctx, farm_id: str):
    """A cleanup deleting the farm's /aws/deadline log groups until two reads in a row find none."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def clear() -> None:
        quiet = 0
        for _ in range(15):
            found = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            quiet = quiet + 1 if not found else 0
            if quiet == 2:
                return
            for name in found:
                _tolerate(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"log groups under {prefix} kept coming back: {found!r}")

    return clear


def _worker_role(ctx, farm_id: str) -> str:
    """A fleet role the Deadline Cloud credentials service may assume, allowed only the worker calls."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dlwk-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    worker_calls = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["deadline:AssumeFleetRoleForWorker", "deadline:UpdateWorker", "deadline:UpdateWorkerSchedule",
                    "deadline:BatchGetJobEntity", "deadline:AssumeQueueRoleForWorker"],
         "Resource": f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}/*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/deadline/{farm_id}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="worker-calls", PolicyDocument=json.dumps(worker_calls))
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role_policy(RoleName=name, PolicyName="worker-calls"),
                             "NoSuchEntity"))
    return arn


def _render_farm(ctx, dl) -> dict:
    """A farm, a customer-managed fleet serving one queue, and one STARTED worker of that fleet."""
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABELS)["farmId"]
    ctx.on_cleanup(_tolerate(lambda: _persist(lambda: dl.delete_farm(farmId=farm), ("ConflictException",)),
                             "ResourceNotFoundException"))
    ctx.on_cleanup(_clear_farm_logs(ctx, farm))
    role_arn = _worker_role(ctx, farm)

    # IAM may not yet show the new role's policy to CreateFleet, which validates it.
    fleet = _persist(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn, maxWorkerCount=1,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1}, "memoryMiB": {"min": 512},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
        tags=_LABELS), ("ValidationException", "AccessDeniedException"))["fleetId"]

    def delete_fleet() -> None:
        dl.delete_fleet(farmId=farm, fleetId=fleet)
        _poll(ctx, lambda: _vanished(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), bool, "fleet deleted")

    ctx.on_cleanup(_tolerate(delete_fleet, "ResourceNotFoundException"))
    status = _poll(ctx, lambda: dl.get_fleet(farmId=farm, fleetId=fleet)["status"],
                   lambda s: s != "CREATE_IN_PROGRESS", "fleet created")
    assert status == "ACTIVE", f"the fleet should be ACTIVE, got {status!r}"

    queue = dl.create_queue(farmId=farm, displayName=ctx.unique_name("sim2real-queue-"),
                            jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABELS)["queueId"]

    def delete_queue() -> None:
        dl.delete_queue(farmId=farm, queueId=queue)
        _poll(ctx, lambda: _vanished(lambda: dl.get_queue(farmId=farm, queueId=queue)), bool, "queue deleted")

    ctx.on_cleanup(_tolerate(delete_queue, "ResourceNotFoundException"))

    dl.create_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    def delete_association() -> None:
        dl.update_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet,
                                          status="STOP_SCHEDULING_AND_CANCEL_TASKS")
        _poll(ctx, lambda: dl.get_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)["status"],
              lambda s: s == "STOPPED", "association stopped")
        dl.delete_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    ctx.on_cleanup(_tolerate(delete_association, "ResourceNotFoundException"))

    worker = dl.create_worker(farmId=farm, fleetId=fleet, tags=_LABELS)["workerId"]

    def delete_worker() -> None:
        _tolerate(lambda: _persist(lambda: dl.update_worker(
            farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED", capabilities=_HOST),
            ("ConflictException",)), "ResourceNotFoundException")()
        _persist(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker), ("ConflictException",))

    ctx.on_cleanup(_tolerate(delete_worker, "ResourceNotFoundException"))
    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST)
    return {"farmId": farm, "fleetId": fleet, "queueId": queue, "workerId": worker}


def _submit(ctx, dl, farm: dict) -> str:
    """A one-task job from a template written here, once the scheduler finds it READY."""
    template = json.dumps({
        "specificationVersion": "jobtemplate-2023-09", "name": "sim2real-single-frame",
        "steps": [{"name": "frame", "script": {"actions": {"onRun": {"command": "echo", "args": ["frame"]}}}}],
    })
    job = dl.create_job(farmId=farm["farmId"], queueId=farm["queueId"], template=template,
                        templateType="JSON", priority=50)["jobId"]

    def read():
        return dl.get_job(farmId=farm["farmId"], queueId=farm["queueId"], jobId=job)

    seen = _poll(ctx, read, lambda j: j["lifecycleStatus"] != "CREATE_IN_PROGRESS" and j["taskRunStatus"] != "PENDING",
                 "job evaluated")
    # A job evaluated before the association reaches the scheduler is NOT_COMPATIBLE until requeued.
    for _ in range(4):
        if seen["taskRunStatus"] != "NOT_COMPATIBLE":
            break
        dl.update_job(farmId=farm["farmId"], queueId=farm["queueId"], jobId=job, targetTaskRunStatus="READY")
        seen = _poll(ctx, read, lambda j: j["taskRunStatus"] != "NOT_COMPATIBLE", "job requeued", want_s=30.0)
    assert seen["taskRunStatus"] == "READY", f"the job should be READY for the fleet, got {seen['taskRunStatus']!r}"
    return job


def _heartbeat(dl, farm: dict, **report) -> dict:
    """One UpdateWorkerSchedule call as the worker; ConflictException means the farm is still settling."""
    return _persist(lambda: dl.update_worker_schedule(farmId=farm["farmId"], fleetId=farm["fleetId"],
                                                      workerId=farm["workerId"], **report),
                    ("ConflictException",))


def _first_session(ctx, dl, farm: dict, job: str) -> tuple[str, dict]:
    """The session the scheduler hands the worker for ``job``, and its assignment entry."""
    schedule = _poll(ctx, lambda: _heartbeat(dl, farm), lambda s: bool(s["assignedSessions"]),
                     "a session assigned to the worker")
    assigned = schedule["assignedSessions"]
    assert [a["jobId"] for a in assigned.values()] == [job], (
        f"the worker should hold one session, for its own job; got {len(assigned)} for "
        f"{[a['jobId'] == job for a in assigned.values()]!r} (True = own job)"
    )
    session_id = next(iter(assigned))
    assert _SESSION_ID.match(session_id), f"session id has an unexpected shape: {session_id!r}"
    return session_id, assigned[session_id]


def _sessions(dl, farm: dict, job: str) -> list:
    out, token = [], None
    while True:
        page = dl.list_sessions(farmId=farm["farmId"], queueId=farm["queueId"], jobId=job,
                                **({"nextToken": token} if token else {}))
        out += page["sessions"]
        token = page.get("nextToken")
        if not token:
            return out


def _summary(listing: list, session_id: str) -> dict | None:
    return next((s for s in listing if s["sessionId"] == session_id), None)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListSessions lists a job's session once the scheduler assigns it, as STARTED on its worker,
    and after the session is ended lists it ENDED with its end time and the caller who ended it.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/APIReference/API_ListSessions.html
    """
    dl = ctx.client("deadline")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    farm = _render_farm(ctx, dl)
    job = _submit(ctx, dl, farm)
    unassigned = _sessions(dl, farm, job)
    assert unassigned == [], f"a job no worker has picked up has no sessions, got {len(unassigned)}"

    session_id, assignment = _first_session(ctx, dl, farm, job)
    listing = _poll(ctx, lambda: _sessions(dl, farm, job), lambda s: _summary(s, session_id) is not None,
                    "the assigned session listed")
    live = _summary(listing, session_id)
    assert (live["fleetId"], live["workerId"]) == (farm["fleetId"], farm["workerId"]), (
        "the listed session must name the fleet and worker it was assigned to"
    )
    assert live["lifecycleStatus"] == "STARTED", f"the listed session is STARTED, got {live['lifecycleStatus']!r}"
    assert "endedAt" not in live, f"a running session lists no end time, got {live.get('endedAt')!r}"

    dl.update_session(farmId=farm["farmId"], queueId=farm["queueId"], jobId=job, sessionId=session_id,
                      targetLifecycleStatus="ENDED")
    schedule = _poll(ctx, lambda: _heartbeat(dl, farm), lambda s: session_id in s["cancelSessionActions"],
                     "the worker told to cancel the session's actions")
    now = datetime.datetime.now(datetime.timezone.utc)
    _heartbeat(dl, farm, updatedSessionActions={
        action: {"completedStatus": "CANCELED", "startedAt": now, "endedAt": now}
        for action in schedule["cancelSessionActions"][session_id]
    })
    listing = _poll(ctx, lambda: _sessions(dl, farm, job),
                    lambda s: (_summary(s, session_id) or {}).get("lifecycleStatus") in ("ENDED", "UPDATE_FAILED"),
                    "the ended session listed in a terminal state")
    ended = _summary(listing, session_id)
    assert ended["lifecycleStatus"] == "ENDED", f"the session should list ENDED, got {ended['lifecycleStatus']!r}"
    assert ended["endedAt"] >= ended["startedAt"], (
        f"a session ends after it starts: started {ended['startedAt']!r}, ended {ended['endedAt']!r}"
    )
    assert ended["updatedBy"] == caller, "the ended session must name the caller who ended it as updatedBy"
    assert (ended["fleetId"], ended["workerId"]) == (farm["fleetId"], farm["workerId"]), (
        "ending a session must not change the worker it is listed under"
    )
    strays = [s["sessionId"] for s in listing if s["workerId"] != farm["workerId"]]
    assert strays == [], f"every session of the job ran on the one worker, {len(strays)} did not"
    assert assignment["jobId"] == job, "the assignment that opened the session names the job it lists under"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
