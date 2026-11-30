"""batch-get-job-entity-reports-per-job-why-attachments-are-not-returned."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-job-entity-reports-per-job-why-attachments-are-not-returned"
GROUP = "worker-data-plane"
SERVICES = ["deadline"]

_TAG = {"sim2real": CHECK}
_WORKER_POLICY = "AWSDeadlineCloud-FleetWorker"
_HOST = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0}, {"name": "amount.worker.memory", "value": 2048.0}],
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


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker asking for job attachments is told per job: a job it is not assigned does not exist for it,
    and its assigned job without attachments has none, while that job's own details are returned.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/APIReference/API_BatchGetJobEntity.html
    """
    dl = ctx.client("deadline")
    farm, farm_arn = _farm(ctx, dl)
    _, role_arn = _fleet_role(ctx, farm_arn)
    fleet = _fleet(ctx, dl, farm, role_arn)
    served = _queue(ctx, dl, farm)
    _serve(ctx, dl, farm, served, fleet)
    elsewhere = _queue(ctx, dl, farm)
    worker = _worker(ctx, dl, farm, fleet)
    mine = _ready_job(dl, farm, served)
    theirs = _shaped(dl.create_job(farmId=farm, queueId=elsewhere, template=_TEMPLATE, templateType="JSON",
                                   priority=50)["jobId"], _JOB_ID)

    def ask(*identifiers):
        return dl.batch_get_job_entity(farmId=farm, fleetId=fleet, workerId=worker, identifiers=list(identifiers))

    unseen = f"Resource of type job with id {mine} does not exist."
    before = ask({"jobAttachmentDetails": {"jobId": mine}})
    assert before["entities"] == [], f"an unassigned worker was handed {before['entities']!r}"
    assert before["errors"] == [{"jobAttachmentDetails": {
        "jobId": mine, "code": "ResourceNotFoundException", "message": unseen}}], (
        f"before its assignment the worker cannot see the job, got {before['errors']!r}"
    )

    plan = _poll(lambda: _while_busy(lambda: dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker)),
                 lambda s: bool(s["assignedSessions"]), "a session assigned to the worker")
    sessions = list(plan["assignedSessions"].values())
    assert [s["jobId"] for s in sessions] == [mine], f"expected one session on the served job, got {sessions!r}"
    ctx.on_cleanup(_complete(dl, farm, fleet, worker, [a["sessionActionId"] for a in sessions[0]["sessionActions"]]))

    after = ask({"jobAttachmentDetails": {"jobId": mine}}, {"jobAttachmentDetails": {"jobId": theirs}},
                {"jobDetails": {"jobId": mine}})
    assert [(list(e), e[next(iter(e))]["jobId"] == mine) for e in after["entities"]] == [(["jobDetails"], True)], (
        f"only the assigned job's details come back, got {[list(e) for e in after['entities']]!r}"
    )
    details = after["entities"][0]["jobDetails"]
    assert (details["schemaVersion"], details.get("jobRunAsUser"), details["logGroupName"]) == (
        "jobtemplate-2023-09", {"runAs": "WORKER_AGENT_USER"}, f"/aws/deadline/{farm}/{served}"), (
        "the job's details must carry its template's schema version, its queue's run-as user and its queue's log "
        f"group; got {details.get('schemaVersion')!r}, {details.get('jobRunAsUser')!r}, {details.get('logGroupName')!r}"
    )
    failures = {(e["jobAttachmentDetails"]["jobId"] == mine, e["jobAttachmentDetails"]["code"],
                 e["jobAttachmentDetails"]["message"]) for e in after["errors"]}
    assert [list(e) for e in after["errors"]] == [["jobAttachmentDetails"]] * 2, (
        f"expected two attachment errors, got {[list(e) for e in after['errors']]!r}"
    )
    assert failures == {
        (True, "ResourceNotFoundException", f"The {mine} does not have job attachments"),
        (False, "ResourceNotFoundException", f"Resource of type job with id {theirs} does not exist."),
    }, f"unexpected attachment errors {failures!r} (True = the assigned job)"


_TEMPLATE = json.dumps({
    "specificationVersion": "jobtemplate-2023-09",
    "name": "sim2real-attachments",
    "steps": [{"name": "frame", "script": {"actions": {"onRun": {"command": "true"}}}}],
})


def _queue(ctx, dl, farm: str) -> str:
    """A queue whose jobs run as the worker agent's own user; its cleanup waits until it is gone."""
    queue = dl.create_queue(farmId=farm, displayName=ctx.unique_name("sim2real-queue-"),
                            jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_TAG)["queueId"]

    def drop() -> None:
        _while_busy(lambda: dl.delete_queue(farmId=farm, queueId=queue))
        _poll(lambda: _is_gone(lambda: dl.get_queue(farmId=farm, queueId=queue)), bool, "queue deleted")

    ctx.on_cleanup(_undo(drop, "ResourceNotFoundException"))
    return _shaped(queue, r"queue-[0-9a-f]{32}")


def _serve(ctx, dl, farm: str, queue: str, fleet: str) -> None:
    """The fleet takes the queue's work; the cleanup stops scheduling, waits for STOPPED, then deletes."""
    dl.create_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    def drop() -> None:
        dl.update_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet,
                                          status="STOP_SCHEDULING_AND_CANCEL_TASKS")
        _poll(lambda: dl.get_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)["status"],
              lambda s: s == "STOPPED", "association stopped")
        dl.delete_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    ctx.on_cleanup(_undo(drop, "ResourceNotFoundException"))


def _ready_job(dl, farm: str, queue: str) -> str:
    """A one-task job once it is READY; a job judged before the fleet was seen is requeued a few times."""
    job = _shaped(dl.create_job(farmId=farm, queueId=queue, template=_TEMPLATE, templateType="JSON",
                                priority=50)["jobId"], _JOB_ID)

    def read():
        return dl.get_job(farmId=farm, queueId=queue, jobId=job)

    seen = _poll(read, lambda j: j["lifecycleStatus"] != "CREATE_IN_PROGRESS" and j["taskRunStatus"] != "PENDING",
                 "job evaluated")
    for _ in range(5):
        if seen["taskRunStatus"] != "NOT_COMPATIBLE":
            break
        dl.update_job(farmId=farm, queueId=queue, jobId=job, targetTaskRunStatus="READY")
        for _ in range(10):
            seen = read()
            if seen["taskRunStatus"] == "READY":
                break
            time.sleep(2)
    assert seen["taskRunStatus"] == "READY", f"the served queue's job reads {seen['taskRunStatus']!r}, not READY"
    return job


def _complete(dl, farm: str, fleet: str, worker: str, action_ids: list):
    """A cleanup reporting each assigned action SUCCEEDED, so the session closes before the worker stops."""

    def report() -> None:
        now = datetime.datetime.now(datetime.timezone.utc)
        done = {"completedStatus": "SUCCEEDED", "processExitCode": 0, "startedAt": now, "endedAt": now,
                "progressPercent": 100.0}
        _while_busy(lambda: dl.update_worker_schedule(farmId=farm, fleetId=fleet, workerId=worker,
                                                      updatedSessionActions={a: dict(done) for a in action_ids}))

    return report


_FLEET_ID = r"fleet-[0-9a-f]{32}"
_WORKER_ID = r"worker-[0-9a-f]{32}"
_JOB_ID = r"job-[0-9a-f]{32}"


def _shaped(value: str, pattern: str) -> str:
    """``value`` once it matches the documented identifier ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{value!r} does not match {pattern}"
    return value


def _undo(fn, *absent: str):
    """A cleanup calling ``fn``; it returns quietly only on the resource's own not-found codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _poll(read, ok, label: str, *, limit_s: float = 150.0):
    """Read until ``ok`` holds; raise naming the last value once the limit passes."""
    stop = time.monotonic() + limit_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: still not reached after {limit_s:.0f}s, last read {seen!r}")
        time.sleep(2)


def _while_busy(fn, *, codes: tuple[str, ...] = ("ConflictException",), tries: int = 8):
    """``fn()`` repeated with backoff while Deadline Cloud answers one of ``codes``."""
    pause = 2.0
    for n in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or n == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable: the last attempt either returns or raises")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn()`` is refused with; a success raises, naming what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded with members {sorted(out)!r}")


def _is_gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _farm(ctx, dl) -> tuple[str, str]:
    """A new farm, its ARN, and a cleanup that also removes the log groups made under it."""
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_TAG)["farmId"]
    ctx.on_cleanup(_undo(lambda: _while_busy(lambda: dl.delete_farm(farmId=farm)), "ResourceNotFoundException"))
    _shaped(farm, r"farm-[0-9a-f]{32}")
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm}/"

    def drop_logs() -> None:
        quiet = 0
        for _ in range(15):
            found = [g["logGroupName"] for g in logs.describe_log_groups(logGroupNamePrefix=prefix)["logGroups"]]
            quiet = 0 if found else quiet + 1
            if quiet == 2:
                return
            for name in found:
                _undo(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"log groups under {prefix} were still present: {found!r}")

    ctx.on_cleanup(drop_logs)
    return farm, f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}"


def _fleet_role(ctx, farm_arn: str) -> tuple[str, str]:
    """A worker role Deadline Cloud's credentials service may assume on behalf of this farm only."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dlw-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}, "ArnEquals": {"aws:SourceArn": farm_arn}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_WORKER_POLICY,
                        PolicyDocument=_worker_policy_document(ctx))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_WORKER_POLICY), "NoSuchEntity"))
    return name, arn


def _fleet(ctx, dl, farm: str, role_arn: str) -> str:
    """An ACTIVE customer-managed Linux fleet of one worker; its cleanup waits until it is gone."""
    fleet = _while_busy(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-fleet-"), roleArn=role_arn, maxWorkerCount=1,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1}, "memoryMiB": {"min": 512},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
        tags=_TAG,
    ), codes=("ValidationException", "AccessDeniedException"))["fleetId"]

    def drop() -> None:
        _while_busy(lambda: dl.delete_fleet(farmId=farm, fleetId=fleet))
        _poll(lambda: _is_gone(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), bool, "fleet deleted", limit_s=240)

    ctx.on_cleanup(_undo(drop, "ResourceNotFoundException"))
    _shaped(fleet, _FLEET_ID)
    status = _poll(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)["status"],
                   lambda s: s != "CREATE_IN_PROGRESS", "fleet created")
    assert status == "ACTIVE", f"the new fleet settled in {status!r}, expected ACTIVE"
    return fleet


def _worker(ctx, dl, farm: str, fleet: str, *, start: bool = True) -> str:
    """A worker of the fleet, STARTED with capabilities the fleet accepts unless ``start`` is false."""
    worker = dl.create_worker(farmId=farm, fleetId=fleet, tags=_TAG)["workerId"]

    def drop() -> None:
        if dl.get_worker(farmId=farm, fleetId=fleet, workerId=worker)["status"] != "STOPPED":
            _while_busy(lambda: dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STOPPED"))
        _while_busy(lambda: dl.delete_worker(farmId=farm, fleetId=fleet, workerId=worker))

    ctx.on_cleanup(_undo(drop, "ResourceNotFoundException"))
    _shaped(worker, _WORKER_ID)
    if start:
        dl.update_worker(farmId=farm, fleetId=fleet, workerId=worker, status="STARTED", capabilities=_HOST)
    return worker


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
