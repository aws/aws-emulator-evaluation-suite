"""create-job-returns-requested-job-id-in-an-account-scoped-job-arn."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-returns-requested-job-id-in-an-account-scoped-job-arn"
GROUP = "jobs"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, ready, what: str, budget_s: float = 60.0):
    """Re-run ``read`` until ``ready`` holds on its result; raise naming the last result."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ready(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f} s; last read had {len(got)} row(s)")
        time.sleep(1.5)


def _shape(arn, account: str) -> str:
    """An ARN with the account id masked, for a failure message."""
    return str(arn).replace(account, "<account>")


def _job_ids_for_thing(iot, thing: str) -> list:
    ids, token = [], None
    while True:
        kwargs = {"thingName": thing, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_job_executions_for_thing(**kwargs)
        ids += [e["jobId"] for e in page.get("executionSummaries", [])]
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateJob answers with the jobId the caller chose and the ARN job/<jobId> in its own Region
    and account, and DescribeJob reports that same ARN.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_CreateJob.html
    """
    iot = ctx.client("iot")
    thing = ctx.unique_name("sim2real-jobarn-thing-")
    iot.create_thing(thingName=thing, attributePayload={"attributes": {"sim2real": CHECK}})
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    thing_arn = iot.describe_thing(thingName=thing)["thingArn"]

    job_id = ctx.unique_name("sim2real-jobarn-")
    description = "firmware check for a single device"
    created = iot.create_job(
        jobId=job_id,
        targets=[thing_arn],
        document=json.dumps({"operation": "report-version"}),
        description=description,
        targetSelection="SNAPSHOT",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_job(jobId=job_id, force=True),
                             "ResourceNotFoundException"))

    partition = thing_arn.split(":")[1]
    expected_arn = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:job/{job_id}"
    assert created["jobId"] == job_id, (
        f"CreateJob answered jobId {created.get('jobId')!r}, not the requested {job_id!r}"
    )
    assert created["jobArn"] == expected_arn, (
        f"CreateJob answered jobArn {_shape(created.get('jobArn'), ctx.account)!r}, expected "
        f"{_shape(expected_arn, ctx.account)!r}"
    )
    assert created.get("description") == description, (
        f"CreateJob echoed description {created.get('description')!r}, expected {description!r}"
    )

    job = iot.describe_job(jobId=job_id)["job"]
    assert (job["jobId"], job["jobArn"]) == (job_id, expected_arn), (
        f"DescribeJob reports ({job.get('jobId')!r}, {_shape(job.get('jobArn'), ctx.account)!r}), "
        f"expected ({job_id!r}, {_shape(expected_arn, ctx.account)!r})"
    )
    assert job["targets"] == [thing_arn], (
        f"DescribeJob lists {len(job.get('targets', []))} target(s), expected only the created thing"
    )

    listed = _poll(lambda: _job_ids_for_thing(iot, thing), lambda ids: job_id in ids,
                   "ListJobExecutionsForThing naming the requested jobId")
    assert listed == [job_id], (
        f"ListJobExecutionsForThing lists job ids {listed!r}, expected exactly {job_id!r}"
    )

    executions = _poll(
        lambda: iot.list_job_executions_for_job(jobId=job_id).get("executionSummaries", []),
        lambda rows: len(rows) > 0, "a job execution for the target thing",
    )
    matches = [e.get("thingArn") == thing_arn for e in executions]
    assert matches == [True], (
        f"the job has {len(matches)} execution(s), matching the created thing: {matches!r}; "
        "expected exactly one, for the created thing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
