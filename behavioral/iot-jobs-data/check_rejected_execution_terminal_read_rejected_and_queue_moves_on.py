"""rejected-execution-terminal-read-rejected-and-queue-moves-on."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "rejected-execution-terminal-read-rejected-and-queue-moves-on"
GROUP = "device-declined-job"
SERVICES = ["iot-jobs-data"]


def _jobs_pair(ctx):
    """(iot client, jobs data-plane client) where the data plane is the account's ATS host."""
    iot = ctx.client("iot")
    address = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    return iot, ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(address))


def _teardown(undo, *not_found: str):
    """Cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """The (code, status, message) triple ``fn`` is refused with; raises if it succeeds."""
    try:
        got = fn()
    except ClientError as exc:
        meta = exc.response["ResponseMetadata"]
        return exc.response["Error"]["Code"], meta["HTTPStatusCode"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {got!r}")


def _until(read, ok, label, budget_s=180.0):
    """Poll ``read`` every 2 s until ``ok`` holds; job executions are created asynchronously."""
    stop = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = read()
            if ok(last):
                return last
        except (ClientError, EndpointConnectionError) as exc:
            last = exc
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {budget_s}s, last {last!r}")
        time.sleep(2)


def _queue_job(ctx, iot, jobs, device, device_arn, name_prefix):
    """Create a snapshot job on ``device`` and wait until its execution is QUEUED."""
    job_id = ctx.unique_name(name_prefix)
    iot.create_job(
        jobId=job_id, targets=[device_arn], targetSelection="SNAPSHOT",
        document=json.dumps({"action": "rotate-certificate"}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_job(jobId=job_id, force=True), "ResourceNotFoundException")
    )
    queued = _until(
        lambda: jobs.describe_job_execution(thingName=device, jobId=job_id)["execution"],
        lambda e: e["status"] == "QUEUED",
        f"{job_id} queued",
    )
    return job_id, queued


@tags(
    "axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
    "dp:api", "plane:data", "plane:control",
)
def run(ctx) -> None:
    """A device that declines a QUEUED job (REJECTED) ends it: the data-plane read is
    TerminalStateException 410, StartNext skips it, a later update is refused 409, the control plane
    keeps REJECTED with the device's reason, and the next queued job still starts.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-jobs-lifecycle.html
    """
    iot, jobs = _jobs_pair(ctx)

    device = ctx.unique_name("sim2real-behav-ijd-rej-")
    iot.create_thing(thingName=device)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=device), "ResourceNotFoundException"))
    device_arn = iot.describe_thing(thingName=device)["thingArn"]

    declined, queued = _queue_job(ctx, iot, jobs, device, device_arn, "sim2real-behav-ijd-rejjob-")

    rejected = jobs.update_job_execution(
        thingName=device, jobId=declined, status="REJECTED",
        statusDetails={"reason": "unsupported-hardware"},
        expectedVersion=queued["versionNumber"], includeJobExecutionState=True,
    )["executionState"]
    assert rejected["status"] == "REJECTED", f"the update answered {rejected['status']!r}"

    read = _refused(lambda: jobs.describe_job_execution(thingName=device, jobId=declined))
    assert read == (
        "TerminalStateException", 410,
        "Job Execution has reached terminal state. It is neither IN_PROGRESS nor QUEUED",
    ), f"reading the REJECTED execution answered {read!r}"

    pending = jobs.get_pending_job_executions(thingName=device)
    still = [j["jobId"] for j in pending["queuedJobs"] + pending["inProgressJobs"]]
    assert declined not in still, f"the REJECTED execution is still pending: {still!r}"

    nothing = jobs.start_next_pending_job_execution(thingName=device)
    assert "execution" not in nothing, (
        f"StartNextPendingJobExecution picked up the REJECTED job: {nothing['execution']!r}"
    )

    retry = _refused(
        lambda: jobs.update_job_execution(thingName=device, jobId=declined, status="IN_PROGRESS")
    )
    assert retry[:2] == ("InvalidStateTransitionException", 409), (
        f"restarting the REJECTED execution answered {retry!r}"
    )
    assert retry[2].endswith("has already finished with status REJECTED"), (
        f"restarting the REJECTED execution answered {retry!r}"
    )

    record = iot.describe_job_execution(jobId=declined, thingName=device)["execution"]
    assert record["status"] == "REJECTED", f"the control plane reports {record['status']!r}"
    assert record["statusDetails"]["detailsMap"] == {"reason": "unsupported-hardware"}, (
        f"the control plane kept details {record['statusDetails']!r}"
    )
    assert record["versionNumber"] == rejected["versionNumber"], (
        f"the refused restart moved the version from {rejected['versionNumber']} to "
        f"{record['versionNumber']!r}"
    )

    # Twin control: the same device still takes the next job, so the empty start above was the
    # rejection's doing, not a queue that never serves.
    follow_up, _ = _queue_job(ctx, iot, jobs, device, device_arn, "sim2real-behav-ijd-rejnext-")
    taken = jobs.start_next_pending_job_execution(thingName=device)["execution"]
    assert taken["jobId"] == follow_up and taken["status"] == "IN_PROGRESS", (
        f"the next queued job should start IN_PROGRESS, got {taken.get('jobId')!r} in "
        f"{taken.get('status')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
