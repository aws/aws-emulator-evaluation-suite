"""batch-get-job-entity-refuses-each-unknown-entry-under-the-identifiers-it-was-asked-for."""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-job-entity-refuses-each-unknown-entry-under-the-identifiers-it-was-asked-for"
GROUP = "worker-data-plane"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_WORKER_POLICY = "AWSDeadlineCloud-FleetWorker"
_STEP_NAME = "frame-one"
_HOST = {
    "amounts": [
        {"name": "amount.worker.vcpu", "value": 4.0},
        {"name": "amount.worker.memory", "value": 8192.0},
    ],
    "attributes": [
        {"name": "attr.worker.os.family", "values": ["linux"]},
        {"name": "attr.worker.cpu.arch", "values": ["x86_64"]},
    ],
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In one batch from an assigned worker, the known entries come back as entities and each unknown
    entry comes back as one error naming exactly the identifiers that entry was requested with.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/APIReference/API_BatchGetJobEntity.html
    """
    dl = ctx.client("deadline")
    farm, farm_arn = _make_farm(ctx, dl)
    fleet = _make_fleet(ctx, dl, farm, _make_worker_role(ctx, farm_arn))
    queue = _make_queue(ctx, dl, farm)
    _serve(ctx, dl, farm, queue, fleet)
    worker = _make_worker(ctx, dl, farm, fleet)
    job = _submit(dl, farm, queue)
    step = _only_step(dl, farm, queue, job)
    assert re.fullmatch(r"job-[0-9a-f]{32}", job), f"CreateJob returned a malformed jobId {job!r}"
    assert re.fullmatch(r"step-[0-9a-f]{32}", step), f"ListSteps returned a malformed stepId {step!r}"
    session = _await_assignment(dl, farm, fleet, worker)
    assert session["jobId"] == job, "the assigned session must belong to the submitted job"
    ctx.on_cleanup(_report_done(dl, farm, fleet, worker, session["sessionActions"]))

    seed = ctx.unique_name("sim2real-ids-")
    ghost_step = "step-" + hashlib.md5(f"{seed}/step".encode()).hexdigest()
    ghost_job = "job-" + hashlib.md5(f"{seed}/job".encode()).hexdigest()
    ghost_env = f"JOB:{job}:sim2real-no-such-environment"
    names = {job: "<job>", step: "<step>", ghost_step: "<ghost-step>", ghost_job: "<ghost-job>",
             ghost_env: "<ghost-env>"}
    asked = [
        {"stepDetails": {"jobId": job, "stepId": ghost_step}},
        {"jobDetails": {"jobId": job}},
        {"jobDetails": {"jobId": ghost_job}},
        {"environmentDetails": {"jobId": job, "environmentId": ghost_env}},
        {"stepDetails": {"jobId": job, "stepId": step}},
    ]
    got = dl.batch_get_job_entity(farmId=farm, fleetId=fleet, workerId=worker, identifiers=asked)

    served = sorted(_key(e, names) for e in got["entities"])
    assert served == [("jobDetails", "<job>"), ("stepDetails", "<job>", "<step>")], (
        f"only the assigned job and its real step are returned, got {served!r}"
    )
    refused = sorted(_key(e, names) + _verdict(e) for e in got["errors"])
    assert refused == sorted([
        ("environmentDetails", "<job>", "<ghost-env>", "ResourceNotFoundException", True),
        ("jobDetails", "<ghost-job>", "ResourceNotFoundException", True),
        ("stepDetails", "<job>", "<ghost-step>", "ResourceNotFoundException", True),
    ]), f"each unknown entry is refused once under its own identifiers, naming its unknown id, got {refused!r}"
    every = sorted(served + [r[:-2] for r in refused])
    assert every == sorted(_key(a, names) for a in asked), (
        f"every requested entry is answered exactly once, as an entity or an error, got {every!r}"
    )


_ID_FIELDS = ("jobId", "stepId", "environmentId")


def _key(entry: dict, names: dict) -> tuple:
    """(kind, identifier fields...) of a request, entity or error entry, ids replaced by role names."""
    (kind, body), = entry.items()
    return (kind,) + tuple(names.get(body[f], "<other>") for f in _ID_FIELDS if f in body)


def _verdict(error: dict) -> tuple:
    """(code, whether the message names the entry's innermost requested id) of an error entry."""
    (_, body), = error.items()
    innermost = [body[f] for f in _ID_FIELDS if f in body][-1]
    return body["code"], innermost in body["message"]


def _await_assignment(dl, farm: str, fleet: str, worker: str) -> dict:
    """Poll the worker's schedule until the service hands it one session."""
    deadline = time.monotonic() + 150
    while True:
        sessions = _schedule(dl, farm, fleet, worker)["assignedSessions"]
        if sessions:
            assert len(sessions) == 1, f"one job yields one session, got {len(sessions)}"
            return next(iter(sessions.values()))
        if time.monotonic() > deadline:
            raise AssertionError("no session was assigned to the started worker within 150s")
        time.sleep(2)


def _report_done(dl, farm: str, fleet: str, worker: str, actions: list):
    """Cleanup: report every assigned action finished, which closes the worker's session."""

    def finish() -> None:
        stamp = datetime.datetime.now(datetime.timezone.utc)
        done = {"completedStatus": "SUCCEEDED", "processExitCode": 0, "startedAt": stamp, "endedAt": stamp,
                "progressPercent": 100.0}
        _schedule(dl, farm, fleet, worker, updatedSessionActions={a["sessionActionId"]: done for a in actions})

    return finish


def _schedule(dl, farm: str, fleet: str, worker: str, **extra) -> dict:
    """UpdateWorkerSchedule, repeated while the scheduler answers ConflictException."""
    return _patient(lambda: dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker, **extra),
                    ("ConflictException",))


def _submit(dl, farm: str, queue: str) -> str:
    """A one-step job; requeued while the scheduler has not yet matched it to the new fleet."""
    template = {
        "specificationVersion": "jobtemplate-2023-09",
        "name": "sim2real-single-frame",
        "steps": [{"name": _STEP_NAME, "script": {"actions": {"onRun": {"command": "true"}}}}],
    }
    job = dl.create_job(farmId=farm, queueId=queue, template=json.dumps(template), templateType="JSON",
                        priority=50)["jobId"]
    for requeue in range(6):
        state = _until(lambda: dl.get_job(farmId=farm, queueId=queue, jobId=job),
                       lambda j: j["lifecycleStatus"] != "CREATE_IN_PROGRESS" and j["taskRunStatus"] != "PENDING",
                       "the job to be evaluated", 120)
        if state["taskRunStatus"] != "NOT_COMPATIBLE" or requeue == 5:
            break
        dl.update_job(farmId=farm, queueId=queue, jobId=job, targetTaskRunStatus="READY")
        time.sleep(2)  # fixed-wait: the requeue is not visible on the next read at once
    assert state["lifecycleStatus"] == "CREATE_COMPLETE" and state["taskRunStatus"] == "READY", (
        f"the job settled at {state['lifecycleStatus']!r}/{state['taskRunStatus']!r}, not CREATE_COMPLETE/READY"
    )
    return job


def _only_step(dl, farm: str, queue: str, job: str) -> str:
    steps, token = [], None
    while True:
        page = dl.list_steps(farmId=farm, queueId=queue, jobId=job, **({"nextToken": token} if token else {}))
        steps += page["steps"]
        token = page.get("nextToken")
        if not token:
            break
    assert [s["name"] for s in steps] == [_STEP_NAME], f"expected the single submitted step, got {steps!r}"
    return steps[0]["stepId"]


# ----- setup and teardown -----


def _teardown(undo, *gone: str):
    """Cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _patient(call, retry_on: tuple[str, ...], tries: int = 10):
    """``call()`` again with growing pauses while it answers a code in ``retry_on``."""
    pause = 1.5
    for attempt in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_on or attempt == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _until(read, ok, what: str, limit_s: float):
    """Read until ``ok`` holds; fail quoting the last read once ``limit_s`` passes."""
    end = time.monotonic() + limit_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"waited {limit_s:.0f}s for {what}; last read {seen!r}")
        time.sleep(2)


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _make_worker_role(ctx, farm_arn: str) -> str:
    """An IAM role that only Deadline Cloud's credential service may assume, for this farm."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dlw-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}, "ArnEquals": {"aws:SourceArn": farm_arn}},
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_WORKER_POLICY,
                        PolicyDocument=_worker_policy_document(ctx))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_WORKER_POLICY), "NoSuchEntity"))
    return arn


def _make_farm(ctx, dl) -> tuple[str, str]:
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_teardown(lambda: _patient(lambda: dl.delete_farm(farmId=farm), ("ConflictException",)),
                             "ResourceNotFoundException"))
    ctx.on_cleanup(_drop_farm_logs(ctx, farm))
    # GetFarm returns no ARN; the role's trust condition names the farm by its documented ARN form
    return farm, f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}"


def _drop_farm_logs(ctx, farm: str):
    """Cleanup: delete the log groups the service opened under the farm, until two reads find none."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm}/"

    def drop() -> None:
        quiet = 0
        for _ in range(20):
            found = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            quiet = quiet + 1 if not found else 0
            if quiet == 2:
                return
            for name in found:
                _teardown(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"log groups under {prefix} kept coming back: {found!r}")

    return drop


def _make_queue(ctx, dl, farm: str) -> str:
    queue = dl.create_queue(farmId=farm, displayName=ctx.unique_name("sim2real-q-"),
                            jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABEL)["queueId"]

    def drop() -> None:
        _patient(lambda: dl.delete_queue(farmId=farm, queueId=queue), ("ConflictException",))
        _until(lambda: _absent(lambda: dl.get_queue(farmId=farm, queueId=queue)), bool, "the queue to go", 120)

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    return queue


def _make_fleet(ctx, dl, farm: str, role_arn: str) -> str:
    """A customer-managed Linux fleet of at most one worker, waited to ACTIVE."""
    spec = {"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
        "vCpuCount": {"min": 2, "max": 8}, "memoryMiB": {"min": 2048, "max": 16384},
        "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}}
    # a freshly made role is refused until IAM has propagated it
    fleet = _patient(lambda: dl.create_fleet(farmId=farm, displayName=ctx.unique_name("sim2real-fl-"),
                                             roleArn=role_arn, maxWorkerCount=1, configuration=spec, tags=_LABEL),
                     ("ValidationException", "AccessDeniedException"))["fleetId"]

    def drop() -> None:
        _patient(lambda: dl.delete_fleet(farmId=farm, fleetId=fleet), ("ConflictException",))
        _until(lambda: _absent(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), bool, "the fleet to go", 180)

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    state = _until(lambda: dl.get_fleet(farmId=farm, fleetId=fleet), lambda f: f["status"] != "CREATE_IN_PROGRESS",
                   "the fleet to leave CREATE_IN_PROGRESS", 120)
    assert state["status"] == "ACTIVE", f"the fleet settled at {state['status']!r}, not ACTIVE"
    return fleet


def _serve(ctx, dl, farm: str, queue: str, fleet: str) -> None:
    dl.create_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    def drop() -> None:
        dl.update_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet,
                                          status="STOP_SCHEDULING_AND_CANCEL_TASKS")
        _until(lambda: dl.get_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)["status"],
               lambda s: s == "STOPPED", "the association to stop", 120)
        dl.delete_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))


def _make_worker(ctx, dl, farm: str, fleet: str) -> str:
    """A STARTED worker whose reported host fits the fleet's capability range."""
    worker = dl.create_worker(farmId=farm, fleetId=fleet, tags=_LABEL)["workerId"]

    def drop() -> None:
        _patient(lambda: dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED",
                                          capabilities=_HOST), ("ConflictException",))
        _patient(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker), ("ConflictException",))

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST)
    return worker


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
