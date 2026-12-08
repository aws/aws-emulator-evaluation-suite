"""search-steps-scoped-to-a-job-returns-only-that-jobs-step."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-steps-scoped-to-a-job-returns-only-that-jobs-step"
GROUP = "job-search"
SERVICES = ["deadline"]

_LABEL = {"sim2real": CHECK}
_STEP_ID = re.compile(r"^step-[0-9a-f]{32}$")


def _quiet_if_gone(undo, *gone: str):
    """Cleanup wrapper: the resource's own not-found codes mean done, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _reap_queue_logs(ctx, farm_id: str):
    """Cleanup deleting the log groups Deadline Cloud made for the farm's queues, until two reads find none."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def reap() -> None:
        clean, left = 0, []
        for _ in range(15):
            left = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            clean = 0 if left else clean + 1
            if clean >= 2:
                return
            for name in left:
                _quiet_if_gone(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"log groups under {prefix} kept coming back: {left!r}")

    return reap


def _until(read, ok, label: str, ctx, *, wait_s: float, pause_s: float = 2.0):
    """Re-read until ``ok`` holds, within the check's remaining time; raise with the last read."""
    stop = time.monotonic() + max(10.0, min(wait_s, ctx.time_left() - 60.0))
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} did not happen; last read {seen!r}")
        time.sleep(pause_s)


def _template(job_name: str, step_name: str) -> str:
    return json.dumps({
        "specificationVersion": "jobtemplate-2023-09",
        "name": job_name,
        "steps": [{"name": step_name, "script": {"actions": {"onRun": {"command": "printf", "args": [step_name]}}}}],
    })


def _submit(ctx, dl, farm_id: str, queue_id: str, job_name: str, step_name: str) -> tuple[str, str]:
    """A one-step job, left once it settles NOT_COMPATIBLE on a queue no fleet serves; returns job and step ids."""
    job_id = dl.create_job(farmId=farm_id, queueId=queue_id, template=_template(job_name, step_name),
                           templateType="JSON", priority=40, tags=_LABEL)["jobId"]
    job = _until(lambda: dl.get_job(farmId=farm_id, queueId=queue_id, jobId=job_id),
                 lambda j: j.get("taskRunStatus") in ("NOT_COMPATIBLE", "FAILED", "CANCELED"),
                 f"job {job_name} settling", ctx, wait_s=180)
    assert job["taskRunStatus"] == "NOT_COMPATIBLE", f"job {job_name} settled as {job['taskRunStatus']!r}"
    steps = dl.list_steps(farmId=farm_id, queueId=queue_id, jobId=job_id)["steps"]
    assert [s["name"] for s in steps] == [step_name], f"job {job_name} listed steps {steps!r}"
    assert _STEP_ID.match(steps[0]["stepId"]), f"step id {steps[0]['stepId']!r} is not step-<32 hex>"
    return job_id, steps[0]["stepId"]


def _search(dl, farm_id: str, queue_id: str, **scope) -> dict:
    return dl.search_steps(farmId=farm_id, queueIds=[queue_id], itemOffset=0, pageSize=10, **scope)


def _searchable(ctx, search, farm_id: str, queue_id: str, want: int) -> dict:
    """SearchSteps over the queue once it reports ``want`` results.

    A new farm answers not-found, then a throttle asking for exponential backoff, while its
    search infrastructure is set up; both are retried a bounded number of times.
    """
    delay, last = 2.0, None
    for _ in range(10):
        try:
            last = _search(search, farm_id, queue_id)
            if last.get("totalResults") == want:
                return last
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ThrottlingException"):
                raise
            last = exc.response["Error"]
        if ctx.time_left() < delay + 60.0:
            break
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    raise AssertionError(f"a queue search never reported {want} steps; last answer {last!r}")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """SearchSteps over a queue holding two jobs finds both jobs' steps, and the same search
    narrowed with jobId returns exactly the one step of that job, with its job, queue and name."""
    dl = ctx.client("deadline")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_quiet_if_gone(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    ctx.on_cleanup(_reap_queue_logs(ctx, farm_id))
    queue_id = dl.create_queue(farmId=farm_id, displayName=ctx.unique_name("sim2real-queue-"),
                               jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_LABEL)["queueId"]
    ctx.on_cleanup(_quiet_if_gone(lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id),
                                  "ResourceNotFoundException"))

    first_job, first_step = _submit(ctx, dl, farm_id, queue_id, "plates", "denoise")
    second_job, second_step = _submit(ctx, dl, farm_id, queue_id, "titles", "typeset")

    # SDK retries off: the bounded backoff in _searchable is the only retry of a search.
    search = ctx.client("deadline", config=Config(retries={"max_attempts": 1, "mode": "standard"}))
    whole = _searchable(ctx, search, farm_id, queue_id, 2)
    found = {s["stepId"]: (s["jobId"], s["queueId"], s["name"]) for s in whole["steps"]}
    assert found == {first_step: (first_job, queue_id, "denoise"), second_step: (second_job, queue_id, "typeset")}, (
        f"a search over the queue should return both jobs' steps, got {found!r}"
    )

    narrowed = _search(search, farm_id, queue_id, jobId=second_job)
    assert narrowed["totalResults"] == 1, f"a search narrowed to one job counted {narrowed['totalResults']!r}"
    assert len(narrowed["steps"]) == 1, f"a search narrowed to one job returned {narrowed['steps']!r}"
    hit = narrowed["steps"][0]
    assert (hit["stepId"], hit["jobId"], hit["queueId"], hit["name"]) == (second_step, second_job, queue_id, "typeset"), (
        f"the narrowed search returned the wrong step: {hit!r}"
    )
    assert (hit["taskRunStatus"], hit["lifecycleStatus"]) == ("NOT_COMPATIBLE", "UPDATE_SUCCEEDED"), (
        f"the found step should carry its settled statuses, got {hit['taskRunStatus']!r} / {hit['lifecycleStatus']!r}"
    )

    step = dl.get_step(farmId=farm_id, queueId=queue_id, jobId=second_job, stepId=second_step)
    assert step["name"] == hit["name"] and step["taskRunStatus"] == hit["taskRunStatus"], (
        f"GetStep and SearchSteps disagree about the step: {step!r} vs {hit!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
