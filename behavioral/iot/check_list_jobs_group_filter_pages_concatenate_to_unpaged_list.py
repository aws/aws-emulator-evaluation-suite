"""list-jobs-group-filter-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-jobs-group-filter-pages-concatenate-to-unpaged-list"
GROUP = "jobs"
SERVICES = ["iot"]

_JOB_COUNT = 3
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


def _unpaged(iot, group):
    """Job ids ListJobs returns for the group, following every issued token at the default size."""
    ids, token = [], None
    for _ in range(20):
        kwargs = {"thingGroupName": group}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_jobs(**kwargs)
        ids += [j["jobId"] for j in page["jobs"]]
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListJobs kept issuing tokens after 20 default-size pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListJobs filtered to one thing group and paged one job at a time returns exactly the jobs
    of the unpaged filtered list, each on one page only.
    """
    iot = ctx.client("iot")
    group = ctx.unique_name("sim2real-jobpg-grp-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_gone_ok(lambda g=group: iot.delete_thing_group(thingGroupName=g),
                            "ResourceNotFoundException"))

    created = []
    for i in range(_JOB_COUNT):
        job_id = ctx.unique_name(f"sim2real-jobpg{i}-")
        iot.create_job(
            jobId=job_id,
            targets=[group_arn],
            document=json.dumps({"step": i}),
            targetSelection="CONTINUOUS",
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda j=job_id: _remove_job(iot, j))
        created.append(job_id)

    deadline = time.monotonic() + 90
    while True:
        unpaged = _unpaged(iot, group)
        if sorted(unpaged) == sorted(created):
            break
        assert time.monotonic() < deadline, (
            f"the group's unpaged ListJobs held {len(unpaged)} job(s), not the {_JOB_COUNT} created"
        )
        time.sleep(2)

    paged, token, sizes = [], None, []
    for _ in range(_JOB_COUNT + 2):
        kwargs = {"thingGroupName": group, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_jobs(**kwargs)
        sizes.append(len(page["jobs"]))
        paged += [j["jobId"] for j in page["jobs"]]
        token = page.get("nextToken")
        if not token:
            break
    assert not token, f"maxResults=1 still issued a token after {len(sizes)} pages for 3 jobs"
    assert all(n <= 1 for n in sizes), f"page sizes with maxResults=1 were {sizes!r}"
    assert len(paged) == len(set(paged)), f"a job appeared on two pages: {len(paged)} rows"
    # The two listings hold the same jobs but need not order them alike.
    assert sorted(paged) == sorted(unpaged) == sorted(created), (
        f"pages held {len(paged)} job(s), the unpaged list {len(unpaged)}, of {_JOB_COUNT} created"
    )
    assert sizes[: _JOB_COUNT] == [1] * _JOB_COUNT, (
        f"the first three pages should each hold one job, sizes were {sizes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
