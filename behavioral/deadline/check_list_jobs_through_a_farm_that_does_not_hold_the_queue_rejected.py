"""list-jobs-through-a-farm-that-does-not-hold-the-queue-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-jobs-through-a-farm-that-does-not-hold-the-queue-rejected"
GROUP = "listing"
SERVICES = ["deadline", "logs"]

_SETTLED = ("FAILED", "CANCELED", "SUCCEEDED", "SUSPENDED", "NOT_COMPATIBLE")
_TEMPLATE = (
    '{"specificationVersion": "jobtemplate-2023-09", "name": "Tally", '
    '"steps": [{"name": "Count", "script": {"actions": {"onRun": {"command": "/bin/true"}}}}]}'
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _archive(ctx, dl, farm_id: str, queue_id: str, job_id: str) -> None:
    """Archive a job once its task run status settles; AWS refuses to archive it before."""
    stop = time.monotonic() + max(10.0, ctx.time_left() - 30.0)
    while True:
        job = dl.get_job(farmId=farm_id, queueId=queue_id, jobId=job_id)
        if job.get("taskRunStatus") in _SETTLED:
            break
        if time.monotonic() > stop:
            raise RuntimeError(f"cleanup: job {job_id} has not settled, so it cannot be archived; "
                               f"taskRunStatus {job.get('taskRunStatus')!r}")
        time.sleep(2)
    dl.update_job(farmId=farm_id, queueId=queue_id, jobId=job_id, lifecycleStatus="ARCHIVED")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _farm_and_queue(ctx, dl, label: str) -> tuple[str, str]:
    farm_id = dl.create_farm(displayName=ctx.unique_name(f"sim2real-behav-lj{label}-farm-"),
                             tags={"sim2real": "behavioral"})["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.match(r"^farm-[0-9a-f]{32}$", farm_id), f"farmId has the wrong shape: {farm_id!r}"
    queue_id = dl.create_queue(farmId=farm_id,
                               displayName=ctx.unique_name(f"sim2real-behav-lj{label}-q-"),
                               tags={"sim2real": "behavioral"})["queueId"]
    ctx.on_cleanup(lambda: _drop_queue_log_group(ctx.client("logs"), farm_id, queue_id))
    ctx.on_cleanup(_teardown(lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id),
                             "ResourceNotFoundException"))
    assert re.match(r"^queue-[0-9a-f]{32}$", queue_id), f"queueId has the wrong shape: {queue_id!r}"
    return farm_id, queue_id


def _drop_queue_log_group(logs, farm_id: str, queue_id: str) -> None:
    """Delete the log group Deadline Cloud makes for a queue; deleting the queue leaves it behind."""
    name = f"/aws/deadline/{farm_id}/{queue_id}"
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    left = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
    assert not any(g["logGroupName"] == name for g in left), f"log group {name} is still present"


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListJobs names a queue through its own farm only: the same queue id under another farm is
    refused as a queue that does not exist, while its own farm lists the job it holds.
    """
    dl = ctx.client("deadline")
    holder_farm, queue_id = _farm_and_queue(ctx, dl, "h")
    other_farm, other_queue = _farm_and_queue(ctx, dl, "o")

    job_id = dl.create_job(farmId=holder_farm, queueId=queue_id, template=_TEMPLATE,
                           templateType="JSON", priority=33)["jobId"]
    ctx.on_cleanup(_teardown(lambda: _archive(ctx, dl, holder_farm, queue_id, job_id),
                             "ResourceNotFoundException"))
    assert re.match(r"^job-[0-9a-f]{32}$", job_id), f"jobId has the wrong shape: {job_id!r}"

    listed = [j for p in dl.get_paginator("list_jobs").paginate(farmId=holder_farm, queueId=queue_id)
              for j in p["jobs"]]
    assert [(j["jobId"], j["name"], j["priority"]) for j in listed] == [(job_id, "Tally", 33)], (
        f"the queue's own farm listed {listed!r}"
    )

    code, message = _refusal(lambda: dl.list_jobs(farmId=other_farm, queueId=queue_id))
    assert code == "ResourceNotFoundException", (
        f"ListJobs through a farm that does not hold the queue answered {code!r}: {message!r}"
    )
    # The message template is graded with the run's queue id masked between its two fixed parts.
    assert message.startswith("Resource of type queue with id ") and message.endswith(
        " does not exist."), f"the refusal message is not the missing-queue template: {message!r}"
    named = message.removeprefix("Resource of type queue with id ").removesuffix(" does not exist.")
    assert re.fullmatch(r"queue-[0-9a-f]{32}", named) and named == queue_id, (
        f"the refusal message does not name the requested queue; it names {named!r}"
    )

    # The other farm's own queue lists fine and holds none of the holder's jobs.
    others = [j for p in dl.get_paginator("list_jobs").paginate(farmId=other_farm, queueId=other_queue)
              for j in p["jobs"]]
    assert others == [], f"a fresh queue of the other farm listed {others!r}"

    again = [j["jobId"] for p in dl.get_paginator("list_jobs").paginate(farmId=holder_farm,
                                                                       queueId=queue_id)
             for j in p["jobs"]]
    assert again == [job_id], f"after the refusal the holder farm listed {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
