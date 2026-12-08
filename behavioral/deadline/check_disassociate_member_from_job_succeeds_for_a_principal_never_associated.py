"""disassociate-member-from-job-succeeds-for-a-principal-never-associated."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-member-from-job-succeeds-for-a-principal-never-associated"
GROUP = "membership"
SERVICES = ["deadline"]

# A well-formed IAM Identity Center user id that was never made a member of anything.
_USER = "00000000-0000-4000-8000-0000000000e5"
_NO_JOB = "job-" + "0" * 32
_LABEL = {"sim2real": "disassociate-member-from-job"}
_TEMPLATE = json.dumps({
    "specificationVersion": "jobtemplate-2023-09",
    "name": "NoMembers",
    "steps": [{"name": "Single", "script": {"actions": {"onRun": {"command": "/bin/true"}}}}],
})


def _undo(fn, *gone: str):
    def runner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return runner


def _service_log_sweep(ctx, farm_id: str):
    """Deletes the log groups the service opens under the farm, until three reads in a row find none."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def sweep() -> None:
        quiet = 0
        for _ in range(20):
            pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
            names = [g["logGroupName"] for page in pages for g in page["logGroups"]]
            for group in names:
                _undo(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")()
            quiet = 0 if names else quiet + 1
            if quiet == 3:
                return
            time.sleep(2)
        raise AssertionError(f"log groups under the farm prefix kept reappearing: {len(names)} still listed")

    return sweep


def _body(response: dict) -> dict:
    return {k: v for k, v in response.items() if k != "ResponseMetadata"}


def _suspended(ctx, dl, farm_id: str, queue_id: str, job_id: str) -> dict:
    """The job once its task-run status is the SUSPENDED it was submitted with."""
    limit = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 90.0))
    while True:
        job = dl.get_job(farmId=farm_id, queueId=queue_id, jobId=job_id)
        if job.get("taskRunStatus") == "SUSPENDED":
            return job
        if time.monotonic() > limit:
            raise AssertionError(f"job taskRunStatus stayed {job.get('taskRunStatus')!r}, never SUSPENDED")
        time.sleep(2)


def _archive(ctx, dl, farm_id: str, queue_id: str, job_id: str) -> None:
    _suspended(ctx, dl, farm_id, queue_id, job_id)
    dl.update_job(farmId=farm_id, queueId=queue_id, jobId=job_id, lifecycleStatus="ARCHIVED")


def _member_ids(dl, farm_id: str, queue_id: str, job_id: str) -> list[str]:
    ids: list[str] = []
    pages = dl.get_paginator("list_job_members").paginate(farmId=farm_id, queueId=queue_id, jobId=job_id)
    for page in pages:
        ids.extend(m["principalId"] for m in page["members"])
    return ids


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Removing a user that was never a job member succeeds with an empty answer, also for a job id
    the queue never had, and leaves the job and its member list as they were.
    """
    dl = ctx.client("deadline")
    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_LABEL)["farmId"]
    ctx.on_cleanup(_undo(lambda f=farm_id: dl.delete_farm(farmId=f), "ResourceNotFoundException"))
    # The service opens a log group per queue and fleet; it outlives them, so it is swept after both.
    ctx.on_cleanup(_service_log_sweep(ctx, farm_id))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm returned a malformed id: {farm_id!r}"

    queue_id = dl.create_queue(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-queue-"), tags=_LABEL
    )["queueId"]
    ctx.on_cleanup(_undo(
        lambda f=farm_id, q=queue_id: dl.delete_queue(farmId=f, queueId=q), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"queue-[0-9a-f]{32}", queue_id), f"CreateQueue returned a malformed id: {queue_id!r}"

    job_id = dl.create_job(
        farmId=farm_id, queueId=queue_id, template=_TEMPLATE, templateType="JSON",
        priority=40, targetTaskRunStatus="SUSPENDED",
    )["jobId"]
    ctx.on_cleanup(_undo(
        lambda f=farm_id, q=queue_id, j=job_id: _archive(ctx, dl, f, q, j), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"job-[0-9a-f]{32}", job_id), f"CreateJob returned a malformed id: {job_id!r}"

    before = _suspended(ctx, dl, farm_id, queue_id, job_id)
    assert _member_ids(dl, farm_id, queue_id, job_id) == [], "a new job already lists members"

    answer = dl.disassociate_member_from_job(farmId=farm_id, queueId=queue_id, jobId=job_id, principalId=_USER)
    assert answer["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"removing a non-member answered HTTP {answer['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert _body(answer) == {}, f"removing a non-member returned a body: {_body(answer)!r}"

    after = dl.get_job(farmId=farm_id, queueId=queue_id, jobId=job_id)
    kept = {k: (before.get(k), after.get(k)) for k in ("name", "priority", "taskRunStatus")}
    assert all(b == a for b, a in kept.values()), f"the job changed after removing a non-member: {kept!r}"
    assert after["priority"] == 40, f"job priority is {after['priority']!r}, expected the submitted 40"
    assert _member_ids(dl, farm_id, queue_id, job_id) == [], "the job lists members after removing a non-member"

    # A job id the queue never had is answered the same way rather than as not found.
    other = dl.disassociate_member_from_job(farmId=farm_id, queueId=queue_id, jobId=_NO_JOB, principalId=_USER)
    assert other["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"removing from a job that does not exist answered HTTP {other['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert _body(other) == {}, f"removing from a job that does not exist returned {_body(other)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
