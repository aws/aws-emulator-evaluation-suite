"""batch-get-job-entity-reports-an-environment-the-job-does-not-define-as-not-found."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-job-entity-reports-an-environment-the-job-does-not-define-as-not-found"
GROUP = "worker-job-entities"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_HOST = {
    "amounts": [{"name": "amount.worker.vcpu", "value": 2.0},
                {"name": "amount.worker.memory", "value": 2048.0}],
    "attributes": [{"name": "attr.worker.os.family", "values": ["linux"]},
                   {"name": "attr.worker.cpu.arch", "values": ["x86_64"]}],
}
_ENV = "Prepare"
_MISSING_ENV = "Unpacked"
_WORKER_POLICY = "AWSDeadlineCloud-FleetWorker"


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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ignore_missing(undo):
    """Cleanup wrapper: a ResourceNotFoundException means already gone, anything else raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _patient(call, *, while_codes: tuple[str, ...], tries: int = 8):
    """Run ``call`` again with growing pauses while it answers one of ``while_codes``."""
    pause = 1.5
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in while_codes or n == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable")


def _until(read, ok, label: str, limit_s: float, step_s: float = 2.0):
    """Read until ``ok(value)``; raise naming the last value when ``limit_s`` passes."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} not seen within {limit_s:.0f}s; last read {value!r}")
        time.sleep(step_s)


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_farm_log_groups(ctx, farm_id: str):
    """Cleanup removing the log groups the service opened under this farm's prefix."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def go() -> None:
        quiet = 0
        for _ in range(15):
            found = [g["logGroupName"]
                     for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
                     for g in page["logGroups"]]
            quiet = quiet + 1 if not found else 0
            if quiet == 2:
                return
            for group in found:
                _ignore_missing(lambda g=group: logs.delete_log_group(logGroupName=g))()
            time.sleep(2)
        raise AssertionError(f"log groups under the farm prefix kept coming back: {len(found)} left")

    return go


def _make_farm(ctx, dl) -> tuple[str, str]:
    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-bge-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_ignore_missing(
        lambda: _patient(lambda: dl.delete_farm(farmId=farm_id), while_codes=("ConflictException",))))
    ctx.on_cleanup(_drop_farm_log_groups(ctx, farm_id))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), (
        f"CreateFarm returned a farm id of length {len(farm_id)} not shaped farm-<32 hex>"
    )
    # GetFarm returns no ARN; the fleet role's SourceArn condition names the farm in ARN form.
    return farm_id, f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"


def _make_fleet_role(ctx, farm_arn: str) -> str:
    """A role only Deadline Cloud's credentials service may assume, and only for this farm."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-bge-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnEquals": {"aws:SourceArn": farm_arn}},
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _unless_no_such_entity(lambda: iam.delete_role(RoleName=role)))
    # CreateFleet refuses a role that cannot call the worker APIs; the inline worker policy grants them.
    iam.put_role_policy(RoleName=role, PolicyName=_WORKER_POLICY,
                        PolicyDocument=_worker_policy_document(ctx))
    ctx.on_cleanup(lambda: _unless_no_such_entity(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_WORKER_POLICY)))
    return arn


def _unless_no_such_entity(undo) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _make_fleet(ctx, dl, farm_id: str, role_arn: str) -> str:
    """A customer-managed fleet, waited to ACTIVE; its cleanup waits until the fleet is gone."""
    fleet_id = _patient(lambda: dl.create_fleet(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-bge-fleet-"), roleArn=role_arn,
        maxWorkerCount=1, tags=_LABEL,
        configuration={"customerManaged": {"mode": "NO_SCALING", "workerCapabilities": {
            "vCpuCount": {"min": 1, "max": 8}, "memoryMiB": {"min": 512, "max": 16384},
            "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}},
    ), while_codes=("ValidationException", "AccessDeniedException"))["fleetId"]

    def remove() -> None:
        _patient(lambda: dl.delete_fleet(farmId=farm_id, fleetId=fleet_id), while_codes=("ConflictException",))
        _until(lambda: _absent(lambda: dl.get_fleet(farmId=farm_id, fleetId=fleet_id)), bool,
               "fleet deletion", 240, 3)

    ctx.on_cleanup(_ignore_missing(remove))
    assert re.fullmatch(r"fleet-[0-9a-f]{32}", fleet_id), (
        f"CreateFleet returned a fleet id of length {len(fleet_id)} not shaped fleet-<32 hex>"
    )
    fleet = _until(lambda: dl.get_fleet(farmId=farm_id, fleetId=fleet_id),
                   lambda f: f["status"] != "CREATE_IN_PROGRESS", "fleet creation", 180)
    assert fleet["status"] == "ACTIVE", f"fleet status is {fleet['status']!r}, expected 'ACTIVE'"
    return fleet_id


def _make_worker(ctx, dl, farm_id: str, fleet_id: str) -> str:
    """A worker registered in the fleet and reported STARTED; cleanup stops then deletes it."""
    worker_id = dl.create_worker(farmId=farm_id, fleetId=fleet_id, tags=_LABEL)["workerId"]

    def remove() -> None:
        _patient(lambda: dl.update_worker(farmId=farm_id, fleetId=fleet_id, workerId=worker_id,
                                          status="STOPPED", capabilities=_HOST),
                 while_codes=("ConflictException",))
        _patient(lambda: dl.delete_worker(farmId=farm_id, fleetId=fleet_id, workerId=worker_id),
                 while_codes=("ConflictException",))

    ctx.on_cleanup(_ignore_missing(remove))
    assert re.fullmatch(r"worker-[0-9a-f]{32}", worker_id), (
        f"CreateWorker returned a worker id of length {len(worker_id)} not shaped worker-<32 hex>"
    )
    dl.update_worker(farmId=farm_id, fleetId=fleet_id, workerId=worker_id, status="STARTED",
                     capabilities=_HOST)
    return worker_id

def _make_queue(ctx, dl, farm_id: str) -> str:
    """A queue whose jobs run as the worker agent's own user; cleanup waits until it is gone."""
    queue_id = dl.create_queue(farmId=farm_id, displayName=ctx.unique_name("sim2real-bge-queue-"),
                               jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABEL)["queueId"]

    def remove() -> None:
        _patient(lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id), while_codes=("ConflictException",))
        _until(lambda: _absent(lambda: dl.get_queue(farmId=farm_id, queueId=queue_id)), bool,
               "queue deletion", 180, 3)

    ctx.on_cleanup(_ignore_missing(remove))
    assert re.fullmatch(r"queue-[0-9a-f]{32}", queue_id), (
        f"CreateQueue returned a queue id of length {len(queue_id)} not shaped queue-<32 hex>"
    )
    return queue_id


def _serve(ctx, dl, farm_id: str, queue_id: str, fleet_id: str) -> None:
    """Associate fleet and queue; cleanup stops scheduling, waits for STOPPED, then deletes."""
    dl.create_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id)

    def remove() -> None:
        dl.update_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id,
                                          status="STOP_SCHEDULING_AND_CANCEL_TASKS")
        _until(lambda: dl.get_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id)["status"],
               lambda s: s == "STOPPED", "association stop", 180, 3)
        dl.delete_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id)

    ctx.on_cleanup(_ignore_missing(remove))


def _template() -> str:
    return json.dumps({
        "specificationVersion": "jobtemplate-2023-09",
        "name": "sim2real-environment-job",
        "jobEnvironments": [{"name": _ENV, "variables": {"STAGE_NAME": "prepared"}}],
        "steps": [{"name": "Paint", "script": {"actions": {"onRun": {"command": "true"}}}}],
    })


def _submit(dl, farm_id: str, queue_id: str) -> str:
    """Submit the job and wait until the scheduler has it READY.

    A job evaluated before the new association reaches the scheduler reads NOT_COMPATIBLE; it is
    requeued a bounded number of times until it is READY.
    """
    job_id = dl.create_job(farmId=farm_id, queueId=queue_id, template=_template(), templateType="JSON",
                           priority=50)["jobId"]
    assert re.fullmatch(r"job-[0-9a-f]{32}", job_id), (
        f"CreateJob returned a job id of length {len(job_id)} not shaped job-<32 hex>"
    )

    def status() -> str:
        job = dl.get_job(farmId=farm_id, queueId=queue_id, jobId=job_id)
        return "" if job["lifecycleStatus"] == "CREATE_IN_PROGRESS" else job["taskRunStatus"]

    state = _until(status, lambda s: s not in ("", "PENDING"), "job evaluation", 180)
    for _ in range(5):
        if state != "NOT_COMPATIBLE":
            break
        dl.update_job(farmId=farm_id, queueId=queue_id, jobId=job_id, targetTaskRunStatus="READY")
        state = _until(status, lambda s: s not in ("", "PENDING", "NOT_COMPATIBLE"), "job requeue", 30)
    assert state == "READY", f"the submitted job is {state!r}, expected 'READY'"
    return job_id


def _report_done(dl, farm_id: str, fleet_id: str, worker_id: str, action_ids: list):
    """Cleanup reporting each assigned action SUCCEEDED, so the worker's session closes."""

    def go() -> None:
        at = datetime.datetime.now(datetime.timezone.utc)
        _patient(lambda: dl.update_worker_schedule(
            farmId=farm_id, fleetId=fleet_id, workerId=worker_id,
            updatedSessionActions={a: {"completedStatus": "SUCCEEDED", "processExitCode": 0, "startedAt": at,
                                       "endedAt": at, "progressPercent": 100.0} for a in action_ids}),
            while_codes=("ConflictException",))

    return go


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker reads the job environment its assignment enters through BatchGetJobEntity, and in the
    same batch an environment id the job does not define comes back as a not-found item error.
    """
    dl = ctx.client("deadline")
    farm_id, farm_arn = _make_farm(ctx, dl)
    fleet_id = _make_fleet(ctx, dl, farm_id, _make_fleet_role(ctx, farm_arn))
    queue_id = _make_queue(ctx, dl, farm_id)
    _serve(ctx, dl, farm_id, queue_id, fleet_id)
    worker_id = _make_worker(ctx, dl, farm_id, fleet_id)
    job_id = _submit(dl, farm_id, queue_id)

    def poll() -> dict:
        return _patient(lambda: dl.update_worker_schedule(farmId=farm_id, fleetId=fleet_id, workerId=worker_id),
                        while_codes=("ConflictException",))

    sessions = _until(poll, lambda s: bool(s["assignedSessions"]), "a session for the worker", 150, 4)
    sessions = list(sessions["assignedSessions"].values())
    assert [s["jobId"] for s in sessions] == [job_id], f"expected one session on the submitted job, got {sessions!r}"
    actions = sessions[0]["sessionActions"]
    ctx.on_cleanup(_report_done(dl, farm_id, fleet_id, worker_id, [a["sessionActionId"] for a in actions]))
    entered = [a["definition"]["envEnter"]["environmentId"] for a in actions if "envEnter" in a["definition"]]
    assert len(entered) == 1 and re.fullmatch(rf"JOB:job-[0-9a-f]{{32}}:{_ENV}", entered[0]), (
        f"the session must enter one job environment shaped JOB:job-<32 hex>:{_ENV}, got {len(entered)} envEnter action(s)"
    )
    assert entered == [f"JOB:{job_id}:{_ENV}"], "the entered environment id must name the submitted job"

    missing = f"JOB:{job_id}:{_MISSING_ENV}"
    batch = dl.batch_get_job_entity(farmId=farm_id, fleetId=fleet_id, workerId=worker_id, identifiers=[
        {"environmentDetails": {"jobId": job_id, "environmentId": entered[0]}},
        {"environmentDetails": {"jobId": job_id, "environmentId": missing}},
    ])
    found = [e["environmentDetails"] for e in batch["entities"]]
    assert [(f["jobId"], f["environmentId"]) for f in found] == [(job_id, entered[0])], (
        f"only the defined environment is returned, got {[f.get('environmentId') for f in found]!r}"
    )
    assert found[0]["template"] == {"name": _ENV, "variables": {"STAGE_NAME": "prepared"}}, (
        f"the environment entity must carry the submitted definition, got {found[0]['template']!r}"
    )
    assert found[0]["schemaVersion"] == "jobtemplate-2023-09", f"schemaVersion was {found[0]['schemaVersion']!r}"

    assert [list(e) for e in batch["errors"]] == [["environmentDetails"]], (
        f"exactly one environmentDetails error is expected, got {batch['errors']!r}"
    )
    err = batch["errors"][0]["environmentDetails"]
    assert (err["jobId"], err["environmentId"]) == (job_id, missing), (
        f"the error must name the undefined environment, got {err.get('environmentId')!r}"
    )
    # AWS places the environment id where the resource type belongs in this message.
    expected = ("ResourceNotFoundException", f"Resource of type {missing} with id Environment does not exist.")
    assert (err["code"], err["message"]) == expected, (
        f"the undefined environment was reported as {(err['code'], err['message'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
