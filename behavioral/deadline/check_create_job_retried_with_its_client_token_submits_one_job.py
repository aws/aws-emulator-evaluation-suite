"""create-job-retried-with-its-client-token-submits-one-job."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-retried-with-its-client-token-submits-one-job"
GROUP = "idempotency"
SERVICES = ["deadline"]

_JOB_ID = re.compile(r"^job-[0-9a-f]{32}$")
_FARM_ID = re.compile(r"farm-[0-9a-f]{32}")
_QUEUE_ID = re.compile(r"queue-[0-9a-f]{32}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _farm_log_sweep(ctx, farm_id: str):
    """A cleanup removing the log groups Deadline Cloud opens under the farm, which outlive it."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def sweep() -> None:
        clear = 0
        for _ in range(15):
            found = [
                g["logGroupName"]
                for page in logs.get_paginator("describe_log_groups").paginate(
                    logGroupNamePrefix=prefix
                )
                for g in page["logGroups"]
            ]
            for group in found:
                _teardown(
                    lambda g=group: logs.delete_log_group(logGroupName=g),
                    "ResourceNotFoundException",
                )()
            clear = 0 if found else clear + 1
            if clear == 3:
                return
            time.sleep(2)
        raise AssertionError("log groups under the farm's prefix were still reappearing")

    return sweep


def _template(label: str) -> str:
    return json.dumps(
        {
            "specificationVersion": "jobtemplate-2023-09",
            "name": label,
            "steps": [
                {
                    "name": "render",
                    "script": {"actions": {"onRun": {"command": "/bin/true"}}},
                }
            ],
        }
    )


def _jobs_in(dl, farm_id: str, queue_id: str) -> list[str]:
    ids: list[str] = []
    for page in dl.get_paginator("list_jobs").paginate(farmId=farm_id, queueId=queue_id):
        ids.extend(j["jobId"] for j in page["jobs"])
    return ids


def _listing_settles(dl, farm_id: str, queue_id: str, want: set[str], budget_s: float) -> list:
    """ListJobs of the queue, polled until it holds exactly ``want`` as a set."""
    end = time.monotonic() + budget_s
    while True:
        ids = _jobs_in(dl, farm_id, queue_id)
        if set(ids) == want or time.monotonic() > end:
            return ids
        time.sleep(2)


def _delete_queue(dl, farm_id: str, queue_id: str) -> None:
    for attempt in range(8):
        try:
            dl.delete_queue(farmId=farm_id, queueId=queue_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A queue stays busy while its jobs are still being created.
            if code != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))


@tags("axis:happy-path", "cap:c1", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateJob sent again with the same client token and identical parameters returns the
    first call's job and submits no second job; a fresh token with the same input submits one.
    """
    dl = ctx.client("deadline")
    label = {"sim2real": CHECK}

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-jobtok-"), tags=label)["farmId"]
    ctx.on_cleanup(
        _teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException")
    )
    ctx.on_cleanup(_farm_log_sweep(ctx, farm_id))
    assert isinstance(farm_id, str) and _FARM_ID.fullmatch(farm_id), (
        f"farmId {farm_id!r} is not farm-<32 hex>"
    )
    queue_id = dl.create_queue(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-jobtok-q-"), tags=label
    )["queueId"]
    ctx.on_cleanup(lambda: _delete_queue(dl, farm_id, queue_id))
    assert isinstance(queue_id, str) and _QUEUE_ID.fullmatch(queue_id), (
        f"queueId {queue_id!r} is not queue-<32 hex>"
    )

    request = {
        "farmId": farm_id,
        "queueId": queue_id,
        "template": _template("token-retry"),
        "templateType": "JSON",
        "priority": 37,
        "targetTaskRunStatus": "SUSPENDED",
    }
    token = str(uuid.uuid4())
    first = dl.create_job(clientToken=token, **request)["jobId"]
    assert _JOB_ID.match(first), f"jobId {first!r} is not job-<32 hex>"
    again = dl.create_job(clientToken=token, **request)["jobId"]
    assert again == first, (
        f"the retried CreateJob answered a different job id {again!r}, not the first call's"
    )

    listed = _listing_settles(dl, farm_id, queue_id, {first}, 60.0)
    assert listed == [first], (
        f"after two calls with one token the queue lists {len(listed)} job(s), "
        f"{sum(1 for j in listed if j == first)} of them the first call's"
    )
    got = dl.get_job(farmId=farm_id, queueId=queue_id, jobId=first)
    assert (got["name"], got["priority"]) == ("token-retry", 37), (
        f"the job reads back as name {got.get('name')!r}, priority {got.get('priority')!r}"
    )

    other = dl.create_job(clientToken=str(uuid.uuid4()), **request)["jobId"]
    assert _JOB_ID.match(other) and other != first, (
        f"a new client token answered {'the first job' if other == first else 'a malformed id'}"
    )
    listed = _listing_settles(dl, farm_id, queue_id, {first, other}, 60.0)
    assert sorted(listed) == sorted([first, other]), (
        f"after a call with a second token the queue lists {len(listed)} job(s), "
        f"first present: {first in listed}, second present: {other in listed}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
