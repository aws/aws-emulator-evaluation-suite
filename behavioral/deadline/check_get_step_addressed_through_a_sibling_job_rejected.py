"""get-step-addressed-through-a-sibling-job-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-step-addressed-through-a-sibling-job-rejected"
GROUP = "job-steps"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_STEP_ID = re.compile(r"^step-[0-9a-f]{32}$")


def _swallow_not_found(undo, *gone: str):
    """Cleanup wrapper: only the resource's own not-found codes are taken as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {got!r}")


def _drop_queue_logs(ctx, farm_id: str):
    """Cleanup deleting the log groups Deadline Cloud created for the farm's queue, until two reads find none."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def drop() -> None:
        quiet, present = 0, []
        for _ in range(15):
            present = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            quiet = quiet + 1 if not present else 0
            if quiet >= 2:
                return
            for name in present:
                _swallow_not_found(lambda n=name: logs.delete_log_group(logGroupName=n),
                                   "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"log groups under {prefix} remained: {present!r}")

    return drop


def _job_with_step(ctx, dl, farm_id: str, queue_id: str, step_name: str) -> tuple[str, str]:
    """A one-step job; returns its id and its step's id once the step is listed."""
    template = json.dumps({
        "specificationVersion": "jobtemplate-2023-09",
        "name": f"{step_name}-job",
        "steps": [{"name": step_name, "script": {"actions": {"onRun": {"command": "printf", "args": ["ok"]}}}}],
    })
    job_id = dl.create_job(farmId=farm_id, queueId=queue_id, template=template, templateType="JSON",
                           priority=30, tags=_LABEL)["jobId"]
    stop = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60.0))
    # Steps are readable once the job has left CREATE_IN_PROGRESS.
    while True:
        job = dl.get_job(farmId=farm_id, queueId=queue_id, jobId=job_id)
        if job["lifecycleStatus"] != "CREATE_IN_PROGRESS":
            break
        if time.monotonic() >= stop:
            raise AssertionError(f"job {job_id} stayed CREATE_IN_PROGRESS")
        time.sleep(2)
    assert job["lifecycleStatus"] in ("CREATE_COMPLETE", "UPDATE_IN_PROGRESS", "UPDATE_SUCCEEDED"), (
        f"job {job_id} was not created: {job['lifecycleStatus']!r}"
    )
    steps = dl.list_steps(farmId=farm_id, queueId=queue_id, jobId=job_id)["steps"]
    assert [s["name"] for s in steps] == [step_name], f"expected the one step {step_name!r}, got {steps!r}"
    step_id = steps[0]["stepId"]
    assert _STEP_ID.match(step_id), f"step id {step_id!r} is not step-<32 hex>"
    return job_id, step_id


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetStep returns a step under the job that owns it, and refuses the same step id addressed
    through another job of the same queue as not found, naming the step."""
    dl = ctx.client("deadline")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_swallow_not_found(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    ctx.on_cleanup(_drop_queue_logs(ctx, farm_id))
    queue_id = dl.create_queue(farmId=farm_id, displayName=ctx.unique_name("sim2real-queue-"),
                               jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABEL)["queueId"]
    ctx.on_cleanup(_swallow_not_found(lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id),
                                      "ResourceNotFoundException"))

    owner_job, step_id = _job_with_step(ctx, dl, farm_id, queue_id, "bake")
    sibling_job, sibling_step = _job_with_step(ctx, dl, farm_id, queue_id, "light")
    assert step_id != sibling_step, "two jobs reported the same step id"

    own = dl.get_step(farmId=farm_id, queueId=queue_id, jobId=owner_job, stepId=step_id)
    assert (own["stepId"], own["name"]) == (step_id, "bake"), f"GetStep under the owning job returned {own!r}"

    code, message = _refusal(lambda: dl.get_step(farmId=farm_id, queueId=queue_id, jobId=sibling_job, stepId=step_id))
    assert code == "ResourceNotFoundException", (
        f"a step addressed through a job that does not own it should be not found, got {code!r}: {message!r}"
    )
    assert message.startswith("Resource of type step with id ") and message.endswith(" does not exist."), (
        f"the not-found message should read 'Resource of type step with id <id> does not exist.', got {message!r}"
    )
    assert step_id in message, f"the not-found message should name the step id {step_id!r}, got {message!r}"

    again = dl.get_step(farmId=farm_id, queueId=queue_id, jobId=owner_job, stepId=step_id)
    assert again["stepId"] == step_id and again["name"] == "bake", f"the step changed after the refusal: {again!r}"
    sibling = dl.get_step(farmId=farm_id, queueId=queue_id, jobId=sibling_job, stepId=sibling_step)
    assert sibling["name"] == "light", f"the sibling job's own step reads as {sibling!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
