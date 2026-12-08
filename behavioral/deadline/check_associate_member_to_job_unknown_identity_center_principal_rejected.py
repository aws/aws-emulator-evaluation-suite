"""associate-member-to-job-unknown-identity-center-principal-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-member-to-job-unknown-identity-center-principal-rejected"
GROUP = "membership"
SERVICES = ["deadline"]

# Well-formed IAM Identity Center ids that name no identity store or user.
_STORE = "d-0000000000"
_USER = "00000000-0000-4000-8000-0000000000b2"
_NO_JOB = "job-" + "0" * 32
_LABEL = {"sim2real": "associate-member-to-job"}
_TEMPLATE = json.dumps({
    "specificationVersion": "jobtemplate-2023-09",
    "name": "MembershipTarget",
    "steps": [{"name": "Only", "script": {"actions": {"onRun": {"command": "/bin/true"}}}}],
})


def _refusal(fn) -> tuple[int, str, str]:
    """Status, code and message of the refusal ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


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


def _settled(ctx, dl, farm_id: str, queue_id: str, job_id: str) -> dict:
    """The job once it holds the suspended task-run status it was submitted with."""
    limit = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 90.0))
    while True:
        job = dl.get_job(farmId=farm_id, queueId=queue_id, jobId=job_id)
        if job.get("taskRunStatus") == "SUSPENDED":
            return job
        if time.monotonic() > limit:
            raise AssertionError(f"job never reached taskRunStatus SUSPENDED: {job.get('taskRunStatus')!r}")
        time.sleep(2)


def _archive(ctx, dl, farm_id: str, queue_id: str, job_id: str) -> None:
    _settled(ctx, dl, farm_id, queue_id, job_id)
    dl.update_job(farmId=farm_id, queueId=queue_id, jobId=job_id, lifecycleStatus="ARCHIVED")


def _member_ids(dl, farm_id: str, queue_id: str, job_id: str) -> list[str]:
    ids: list[str] = []
    pages = dl.get_paginator("list_job_members").paginate(farmId=farm_id, queueId=queue_id, jobId=job_id)
    for page in pages:
        ids.extend(m["principalId"] for m in page["members"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Assigning a job membership to an Identity Center user that does not exist is refused as not
    found, naming the principal rather than the job, and the job's member list stays without it.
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
        priority=50, targetTaskRunStatus="SUSPENDED",
    )["jobId"]
    ctx.on_cleanup(_undo(
        lambda f=farm_id, q=queue_id, j=job_id: _archive(ctx, dl, f, q, j), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"job-[0-9a-f]{32}", job_id), f"CreateJob returned a malformed id: {job_id!r}"

    job = _settled(ctx, dl, farm_id, queue_id, job_id)
    assert job["name"] == "MembershipTarget", f"GetJob name is {job['name']!r}, expected the template's"
    assert _USER not in _member_ids(dl, farm_id, queue_id, job_id), "a new job already lists the principal"

    got = _refusal(lambda: dl.associate_member_to_job(
        farmId=farm_id, queueId=queue_id, jobId=job_id, principalId=_USER, principalType="USER",
        identityStoreId=_STORE, membershipLevel="VIEWER",
    ))
    assert got == (404, "ResourceNotFoundException", "Principal ID or Identity Store ID not found."), (
        f"associating an unknown principal with the job answered {got!r}"
    )

    assert _USER not in _member_ids(dl, farm_id, queue_id, job_id), (
        "the refused principal appears among the job members"
    )

    # The same call against a job id the queue never had is refused for the job instead.
    missing = _refusal(lambda: dl.associate_member_to_job(
        farmId=farm_id, queueId=queue_id, jobId=_NO_JOB, principalId=_USER, principalType="USER",
        identityStoreId=_STORE, membershipLevel="VIEWER",
    ))
    assert missing == (
        404, "ResourceNotFoundException", f"Resource of type job with id {_NO_JOB} does not exist.",
    ), f"associating with a job that does not exist answered {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
