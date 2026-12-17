"""delete-job-removes-its-executions-while-a-sibling-jobs-execution-survives."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-job-removes-its-executions-while-a-sibling-jobs-execution-survives'
GROUP = 'job-deletion'
SERVICES = ['iot']


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _await(probe, accept, label: str, limit_s: float = 120.0):
    """Re-read ``probe()`` until ``accept`` approves it; on timeout raise with the final value."""
    stop = time.monotonic() + limit_s
    gap = 1.0
    while True:
        seen = probe()
        if accept(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: still {seen!r} after {limit_s}s")
        time.sleep(gap)
        gap = min(gap * 2, 2.0)


def _ignore_absent(action, *absent: str):
    """Teardown step: an ``absent`` code means already gone, every other error propagates."""
    try:
        action()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in absent:
            raise


def _status_or_none(iot, job_id: str, thing: str):
    try:
        return iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _describe_job_code(iot, job_id: str):
    try:
        return iot.describe_job(jobId=job_id)["job"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _drop_job(iot, job_id: str) -> None:
    """Force-delete ``job_id`` and wait until DescribeJob no longer finds it."""
    _ignore_absent(lambda: iot.delete_job(jobId=job_id, force=True), "ResourceNotFoundException")
    _await(lambda: _describe_job_code(iot, job_id), lambda s: s == "GONE", f"job {job_id} removal",
           limit_s=40.0)


def _thing_job_ids(iot, thing: str) -> set:
    ids = set()
    token = None
    while True:
        kwargs = {"thingName": thing, "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_job_executions_for_thing(**kwargs)
        ids |= {s["jobId"] for s in page["executionSummaries"]}
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteJob deletes the job's own executions: the thing's execution of that job stops resolving
    on the control and device planes, while the same thing's execution of a second job stays QUEUED.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DeleteJob.html
    """
    iot = ctx.client("iot")
    device_host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    device = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(device_host))

    thing = ctx.unique_name("sim2real-djt-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(lambda t=thing: _ignore_absent(lambda: iot.delete_thing(thingName=t),
                                                  "ResourceNotFoundException"))

    doomed = ctx.unique_name("sim2real-djd-")
    kept = ctx.unique_name("sim2real-djk-")
    for job_id, step in ((doomed, "flash"), (kept, "reboot")):
        iot.create_job(
            jobId=job_id,
            targets=[thing_arn],
            document=json.dumps({"step": step}),
            targetSelection="SNAPSHOT",
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda j=job_id: _drop_job(iot, j))
    for job_id in (doomed, kept):
        _await(lambda j=job_id: _status_or_none(iot, j, thing), lambda s: s == "QUEUED",
               f"QUEUED execution of {job_id}")

    before = _await(lambda: device.get_pending_job_executions(thingName=thing)["queuedJobs"],
                    lambda q: {doomed, kept} <= {j["jobId"] for j in q}, "both jobs queued on the device")
    assert len([j for j in before if j["jobId"] in (doomed, kept)]) == 2, (
        f"the device should see one queued execution per job, got {before!r}"
    )

    iot.delete_job(jobId=doomed, force=True)
    _await(lambda: _describe_job_code(iot, doomed), lambda s: s == "GONE", "the deleted job to vanish",
           limit_s=240.0)

    code, text = _refusal(lambda: iot.describe_job(jobId=doomed))
    assert (code, text.replace(doomed, "<job>")) == (
        "ResourceNotFoundException", "Job <job> cannot be found."
    ), f"DescribeJob of the deleted job answered {code!r}: {text!r}"
    code, text = _refusal(lambda: iot.describe_job_execution(jobId=doomed, thingName=thing))
    assert (code, text.replace(doomed, "<job>")) == (
        "ResourceNotFoundException", "Job execution cannot be found as the Job <job> does not exist."
    ), f"DescribeJobExecution of the deleted job's execution answered {code!r}: {text!r}"
    code, text = _refusal(lambda: device.describe_job_execution(jobId=doomed, thingName=thing))
    assert (code, text.replace(doomed, "<job>").replace(thing, "<thing>")) == (
        "ResourceNotFoundException", "Job <job> not found for <thing>"
    ), f"the device's DescribeJobExecution of the deleted job answered {code!r}: {text!r}"

    listed = _await(lambda: _thing_job_ids(iot, thing), lambda ids: doomed not in ids,
                    "the deleted job's execution to leave ListJobExecutionsForThing")
    assert kept in listed, f"the surviving job's execution is missing from the thing's list {sorted(listed)!r}"

    queued = {j["jobId"] for j in device.get_pending_job_executions(thingName=thing)["queuedJobs"]}
    assert kept in queued and doomed not in queued, (
        f"the device queue should hold only the surviving job, got {sorted(queued)!r}"
    )
    survivor = [_status_or_none(iot, kept, thing) for _ in range(3)]
    assert survivor == ["QUEUED"] * 3, f"the surviving execution read {survivor!r}, expected QUEUED thrice"

    # Job deletion can outlast the cleanup budget, so the body removes the second job and waits here.
    iot.delete_job(jobId=kept, force=True)
    _await(lambda: _describe_job_code(iot, kept), lambda s: s == "GONE", "the second job to vanish",
           limit_s=240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
