"""list-jobs-summary-agrees-with-describe-job-once-completed."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-jobs-summary-agrees-with-describe-job-once-completed"
GROUP = "jobs"
SERVICES = ["iot"]

_SHARED = ("completedAt", "createdAt", "isConcurrent", "jobArn", "jobId", "lastUpdatedAt",
           "status", "targetSelection")
_JOB_GONE_BUDGET_S = 240


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so only the resource's own not-found codes count as already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _remove_job(iot, job_id):
    """Force-delete a job and wait until DescribeJob no longer finds it."""
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _JOB_GONE_BUDGET_S
    while True:
        try:
            iot.describe_job(jobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"job still described {_JOB_GONE_BUDGET_S} s after DeleteJob")
        time.sleep(2)


def _summary(iot, job_id):
    """The ListJobs item for ``job_id`` among completed jobs, every page followed, or None."""
    token = None
    for _ in range(20):
        kwargs = {"status": "COMPLETED"}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_jobs(**kwargs)
        for item in page["jobs"]:
            if item["jobId"] == job_id:
                return item
        token = page.get("nextToken")
        if not token:
            return None
    raise AssertionError("ListJobs kept issuing tokens after 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A snapshot job on an empty group completes by itself; then its ListJobs summary and
    DescribeJob agree on every shared member, completedAt included.
    """
    iot = ctx.client("iot")
    group = ctx.unique_name("sim2real-jobrel-grp-")
    made = iot.create_thing_group(thingGroupName=group,
                                  tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda g=group: iot.delete_thing_group(thingGroupName=g),
                            "ResourceNotFoundException"))

    job_id = ctx.unique_name("sim2real-jobrel-")
    created = iot.create_job(
        jobId=job_id,
        targets=[made["thingGroupArn"]],
        document=json.dumps({"action": "noop"}),
        targetSelection="SNAPSHOT",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda j=job_id: _remove_job(iot, j))

    deadline = time.monotonic() + 120
    while True:
        job = iot.describe_job(jobId=job_id)["job"]
        item = _summary(iot, job_id)
        settled = (
            job["status"] == "COMPLETED"
            and not job.get("isConcurrent")
            and item is not None
            and item.get("status") == "COMPLETED"
            and item.get("lastUpdatedAt") == job.get("lastUpdatedAt")
        )
        if settled:
            break
        assert time.monotonic() < deadline, (
            f"after 120 s DescribeJob says {job['status']!r} and ListJobs says "
            f"{None if item is None else item.get('status')!r}"
        )
        time.sleep(2)

    # isConcurrent is a boolean that a finished job may leave out; absent reads as false.
    concurrent = (bool(item.get("isConcurrent")), bool(job.get("isConcurrent")))
    assert concurrent == (False, False), (
        f"isConcurrent of a completed job: ListJobs {item.get('isConcurrent')!r}, "
        f"DescribeJob {job.get('isConcurrent')!r}"
    )
    for member in _SHARED:
        if member == "isConcurrent":
            continue
        assert member in job, f"DescribeJob of the completed job omits {member!r}: {sorted(job)!r}"
        assert member in item, f"the ListJobs item omits {member!r}: {sorted(item)!r}"
        shown = member not in ("jobArn", "jobId")
        assert item[member] == job[member], (
            f"{member}: ListJobs has {item[member] if shown else 'another value'!r}, "
            f"DescribeJob has {job[member] if shown else 'its own'!r}"
        )
    assert job["jobArn"] == created["jobArn"], "DescribeJob names a different ARN than CreateJob"
    assert job["targetSelection"] == "SNAPSHOT", f"targetSelection is {job['targetSelection']!r}"
    assert job["completedAt"] >= job["createdAt"], (
        f"completedAt {job['completedAt']!r} precedes createdAt {job['createdAt']!r}"
    )
    assert job["targets"] == [made["thingGroupArn"]], (
        f"DescribeJob lists {len(job['targets'])} target(s), not the one group the job was given"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
