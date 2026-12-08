"""update-step-cancel-reaches-the-steps-that-depend-on-it-and-not-their-dependencies."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-step-cancel-reaches-the-steps-that-depend-on-it-and-not-their-dependencies"
GROUP = "jobs"
SERVICES = ["deadline"]

_UPSTREAM = "Simulate"
_DOWNSTREAM = "Compose"
_GONE = "ResourceNotFoundException"


def _template() -> str:
    run_echo = {"actions": {"onRun": {"command": "/bin/echo", "args": ["frame"]}}}
    return json.dumps(
        {
            "specificationVersion": "jobtemplate-2023-09",
            "name": "TwoStageJob",
            "steps": [
                {"name": _UPSTREAM, "script": run_echo},
                {"name": _DOWNSTREAM, "dependencies": [{"dependsOn": _UPSTREAM}], "script": run_echo},
            ],
        }
    )


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what: str, cap_s: float = 240.0):
    budget = max(30.0, min(cap_s, ctx.time_left() - 90.0))
    end = time.monotonic() + budget
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {last!r}")
        time.sleep(2)


def _gone(read, what: str, budget_s: float = 40.0) -> None:
    """Return once ``read`` answers not-found; raise if it never does."""
    end = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{what} still present after {budget_s:.0f}s")
        time.sleep(2)


def _all(fn, key: str, **kw) -> list:
    items, token = [], None
    while True:
        page = fn(**kw, **({"nextToken": token} if token else {}))
        items.extend(page[key])
        token = page.get("nextToken")
        if not token:
            return items


def _fleet_role(ctx, farm_id: str) -> str:
    """A role only the Deadline credentials service may assume for this farm's workers."""
    iam = ctx.client("iam")
    ident = ctx.client("sts").get_caller_identity()
    partition = ident["Arn"].split(":")[1]
    farm_arn = f"arn:{partition}:deadline:{ctx.region}:{ident['Account']}:farm/{farm_id}"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "credentials.deadline.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ident["Account"]},
                    "ArnEquals": {"aws:SourceArn": farm_arn},
                },
            }
        ],
    }
    worker = {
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
            }
        ],
    }
    name = ctx.unique_name("sim2real-behav-fleet-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="worker", PolicyDocument=json.dumps(worker))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="worker"), "NoSuchEntity")
    )
    return arn


def _create_fleet(ctx, dl, farm_id: str, role_arn: str) -> str:
    """A customer-managed fleet no worker ever joins, retried while its new role propagates."""
    config = {
        "customerManaged": {
            "mode": "NO_SCALING",
            "workerCapabilities": {
                "vCpuCount": {"min": 1},
                "memoryMiB": {"min": 1024},
                "osFamily": "LINUX",
                "cpuArchitectureType": "x86_64",
            },
        }
    }
    for attempt in range(10):
        try:
            return dl.create_fleet(
                farmId=farm_id,
                displayName=ctx.unique_name("sim2real-behav-fleet-"),
                roleArn=role_arn,
                maxWorkerCount=1,
                configuration=config,
                tags={"sim2real": CHECK},
            )["fleetId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException") or attempt == 9:
                raise
            # fixed-wait: backoff while IAM propagates the role created just before
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("fleet creation retries exhausted")


def _delete_fleet(dl, farm_id: str, fleet_id: str, budget_s: float = 40.0) -> None:
    for attempt in range(6):
        try:
            dl.delete_fleet(farmId=farm_id, fleetId=fleet_id)
            break
        except ClientError as exc:
            # The fleet stays in use until its queue association is fully removed.
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 5:
                raise
            time.sleep(min(2 ** attempt, 8))
    _gone(lambda: dl.get_fleet(farmId=farm_id, fleetId=fleet_id), "fleet", budget_s)


def _drop_association(dl, farm_id: str, queue_id: str, fleet_id: str, budget_s: float = 40.0) -> None:
    ids = {"farmId": farm_id, "queueId": queue_id, "fleetId": fleet_id}
    dl.update_queue_fleet_association(status="STOP_SCHEDULING_AND_CANCEL_TASKS", **ids)
    end = time.monotonic() + budget_s
    while dl.get_queue_fleet_association(**ids)["status"] != "STOPPED":
        if time.monotonic() > end:
            raise AssertionError("queue-fleet association did not reach STOPPED")
        time.sleep(2)
    dl.delete_queue_fleet_association(**ids)
    _gone(lambda: dl.get_queue_fleet_association(**ids), "queue-fleet association", budget_s)


def _settled_job(dl, where: dict, end: float, terminal: bool) -> dict:
    """The job once no update is in flight (and, with ``terminal``, its tasks are finished)."""
    while True:
        job = dl.get_job(**where)
        busy = job["lifecycleStatus"].endswith("_IN_PROGRESS")
        if not busy and (not terminal or job["taskRunStatus"] in ("CANCELED", "SUCCEEDED", "FAILED")):
            return job
        if time.monotonic() > end:
            raise AssertionError(f"job did not settle: {job['lifecycleStatus']!r} {job['taskRunStatus']!r}")
        time.sleep(2)


def _archive_job(dl, where: dict, budget_s: float = 40.0) -> None:
    end = time.monotonic() + budget_s
    job = _settled_job(dl, where, end, terminal=False)
    if job["lifecycleStatus"] == "ARCHIVED":
        return
    if job["taskRunStatus"] not in ("CANCELED", "SUCCEEDED", "FAILED"):
        dl.update_job(targetTaskRunStatus="CANCELED", **where)
    _settled_job(dl, where, end, terminal=True)
    dl.update_job(lifecycleStatus="ARCHIVED", **where)


def _estate(ctx, dl):
    """A farm and a queue served by one idle customer-managed fleet."""
    farm_id = dl.create_farm(
        displayName=ctx.unique_name("sim2real-behav-farm-"), tags={"sim2real": CHECK}
    )["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), _GONE))
    queue_id = dl.create_queue(
        farmId=farm_id,
        displayName=ctx.unique_name("sim2real-behav-queue-"),
        jobRunAsUser={"runAs": "WORKER_AGENT_USER"},
        tags={"sim2real": CHECK},
    )["queueId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id), _GONE))
    role_arn = _fleet_role(ctx, farm_id)
    fleet_id = _create_fleet(ctx, dl, farm_id, role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_fleet(dl, farm_id, fleet_id), _GONE))
    fleet = _poll(
        ctx,
        lambda: dl.get_fleet(farmId=farm_id, fleetId=fleet_id),
        lambda f: f["status"] in ("ACTIVE", "CREATE_FAILED"),
        "fleet ACTIVE",
    )
    assert fleet["status"] == "ACTIVE", f"fleet status: {fleet['status']!r}"
    dl.create_queue_fleet_association(farmId=farm_id, queueId=queue_id, fleetId=fleet_id)
    ctx.on_cleanup(_teardown(lambda: _drop_association(dl, farm_id, queue_id, fleet_id), _GONE))
    return {"farm": farm_id, "queue": queue_id, "fleet": fleet_id, "jobs": []}


def _dismantle(ctx, dl, estate: dict) -> None:
    """Archive every job, then retire the association and the fleet, inside the check's budget."""
    budget = max(40.0, min(150.0, ctx.time_left() - 60.0))
    for where in estate["jobs"]:
        _archive_job(dl, where, budget)
    _drop_association(dl, estate["farm"], estate["queue"], estate["fleet"], budget)
    _delete_fleet(dl, estate["farm"], estate["fleet"], budget)


def _submit(ctx, dl, estate: dict) -> tuple[dict, str, str]:
    """Submit the two-step job; returns its address and the (upstream, downstream) step ids.

    A queue's new fleet association reaches the scheduler shortly after it is created; a job
    judged NOT_COMPATIBLE before then is archived and the job submitted again.
    """
    farm_id, queue_id = estate["farm"], estate["queue"]
    for attempt in range(6):
        job_id = dl.create_job(
            farmId=farm_id, queueId=queue_id, template=_template(), templateType="JSON", priority=50
        )["jobId"]
        where = {"farmId": farm_id, "queueId": queue_id, "jobId": job_id}
        ctx.on_cleanup(_teardown(lambda w=where: _archive_job(dl, w), _GONE))
        estate["jobs"].append(where)
        assert job_id.startswith("job-") and len(job_id) == 36, f"job id shape: {job_id!r}"
        job = _poll(
            ctx,
            lambda: dl.get_job(**where),
            lambda j: j["lifecycleStatus"] != "CREATE_IN_PROGRESS",
            "job creation",
        )
        if job["taskRunStatus"] != "NOT_COMPATIBLE" or attempt == 5:
            break
        # fixed-wait: gives the new association time to reach the scheduler before resubmitting
        time.sleep(5 * (attempt + 1))
    assert job["lifecycleStatus"] == "CREATE_COMPLETE" and job["taskRunStatus"] == "READY", (
        f"job after creation: lifecycle={job['lifecycleStatus']!r} run={job['taskRunStatus']!r}"
    )
    ids = {s["name"]: s["stepId"] for s in _all(dl.list_steps, "steps", **where)}
    assert sorted(ids) == sorted([_UPSTREAM, _DOWNSTREAM]), f"step names listed: {sorted(ids)!r}"
    for sid in ids.values():
        assert sid.startswith("step-") and len(sid) == 37, f"step id shape: {sid!r}"
    return where, ids[_UPSTREAM], ids[_DOWNSTREAM]


def _tasks(dl, where: dict, step_id: str) -> list:
    return [t["runStatus"] for t in _all(dl.list_tasks, "tasks", stepId=step_id, **where)]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Cancelling the upstream step through UpdateStep cancels its own task and the task of the
    step that depends on it, while the same cancel of a downstream step in a second job leaves
    that job's upstream step ready to run."""
    dl = ctx.client("deadline")
    estate = _estate(ctx, dl)
    first, up, down = _submit(ctx, dl, estate)
    second, up2, down2 = _submit(ctx, dl, estate)

    resp = dl.update_step(stepId=up, targetTaskRunStatus="CANCELED", **first)
    resp.pop("ResponseMetadata", None)
    assert resp == {}, f"UpdateStep answers an empty body, got {resp!r}"
    dl.update_step(stepId=down2, targetTaskRunStatus="CANCELED", **second)

    step_up = _poll(
        ctx,
        lambda: dl.get_step(stepId=up, **first),
        lambda s: s["taskRunStatus"] == "CANCELED",
        "upstream step CANCELED",
    )
    assert step_up["taskRunStatusCounts"]["CANCELED"] == 1, (
        f"upstream taskRunStatusCounts: {step_up['taskRunStatusCounts']!r}"
    )
    assert _tasks(dl, first, up) == ["CANCELED"], f"upstream tasks: {_tasks(dl, first, up)!r}"
    step_down = _poll(
        ctx,
        lambda: dl.get_step(stepId=down, **first),
        lambda s: s["taskRunStatus"] == "CANCELED",
        "downstream step CANCELED after its dependency was cancelled",
    )
    assert step_down["taskRunStatusCounts"]["CANCELED"] == 1, (
        f"downstream taskRunStatusCounts: {step_down['taskRunStatusCounts']!r}"
    )
    assert _tasks(dl, first, down) == ["CANCELED"], f"downstream tasks: {_tasks(dl, first, down)!r}"

    # The negative read waits until the consumer's own update has finished, so any reach of the
    # cancel back into its dependency would already be visible.
    settled = _poll(
        ctx,
        lambda: dl.get_step(stepId=down2, **second),
        lambda s: s["taskRunStatus"] == "CANCELED" and s["lifecycleStatus"] != "UPDATE_IN_PROGRESS",
        "second job's downstream step CANCELED with its update finished",
    )
    assert settled["lifecycleStatus"] == "UPDATE_SUCCEEDED", (
        f"second downstream lifecycleStatus: {settled['lifecycleStatus']!r}"
    )
    kept = dl.get_step(stepId=up2, **second)
    assert kept["taskRunStatus"] == "READY" and kept["lifecycleStatus"] == "CREATE_COMPLETE", (
        "cancelling a consumer reached the step it depends on: "
        f"taskRunStatus={kept['taskRunStatus']!r} lifecycleStatus={kept['lifecycleStatus']!r}"
    )
    assert _tasks(dl, second, up2) == ["READY"], f"second upstream tasks: {_tasks(dl, second, up2)!r}"


    _dismantle(ctx, dl, estate)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
