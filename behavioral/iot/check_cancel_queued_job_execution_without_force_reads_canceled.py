"""cancel-queued-job-execution-without-force-reads-canceled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-queued-job-execution-without-force-reads-canceled"
GROUP = "jobs"
SERVICES = ["iot"]


def _gone_or_raise(undo, missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _poll(read, done, what: str, budget_s: float = 60.0):
    """``read()`` until ``done`` holds for its value; raises naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            value = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            value = None
        if value is not None and done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _for_thing(iot, thing: str, status: str) -> set:
    jobs: set = set()
    pages = iot.get_paginator("list_job_executions_for_thing").paginate(thingName=thing, status=status)
    for page in pages:
        jobs.update(s["jobId"] for s in page["executionSummaries"])
    return jobs


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A QUEUED execution cancelled without force reads back CANCELED, not force-cancelled, with the
    cancel's statusDetails, on DescribeJobExecution by thing and by execution number alike.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-jobs-lifecycle.html
    """
    iot = ctx.client("iot")
    kept = ctx.unique_name("sim2real-jobcxl-keep-")
    dropped = ctx.unique_name("sim2real-jobcxl-drop-")
    arns = {}
    for name in (kept, dropped):
        iot.create_thing(thingName=name)
        ctx.on_cleanup(_gone_or_raise(lambda n=name: iot.delete_thing(thingName=n),
                                      "ResourceNotFoundException"))
        arns[name] = iot.describe_thing(thingName=name)["thingArn"]

    job_id = ctx.unique_name("sim2real-jobcxl-")
    iot.create_job(jobId=job_id, targets=[arns[kept], arns[dropped]],
                   document=json.dumps({"step": "reboot"}),
                   tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_or_raise(lambda: iot.delete_job(jobId=job_id, force=True),
                                  "ResourceNotFoundException"))

    queued = {
        name: _poll(lambda n=name: iot.describe_job_execution(jobId=job_id, thingName=n)["execution"],
                    lambda e: e["status"] == "QUEUED", f"a QUEUED execution on {name}")
        for name in (kept, dropped)
    }

    iot.cancel_job_execution(jobId=job_id, thingName=dropped,
                             statusDetails={"reason": "decommissioned"})

    after = iot.describe_job_execution(jobId=job_id, thingName=dropped)["execution"]
    assert after["status"] == "CANCELED", f"the cancelled execution reads {after['status']!r}"
    assert after.get("forceCanceled") is False, (
        f"a cancel without force reads forceCanceled={after.get('forceCanceled')!r}")
    assert after.get("statusDetails") == {"detailsMap": {"reason": "decommissioned"}}, (
        f"statusDetails {after.get('statusDetails')!r} are not the cancel's")
    number = queued[dropped]["executionNumber"]
    assert after["executionNumber"] == number, (
        f"cancelling renumbered the execution: {after['executionNumber']!r} vs {number!r}")
    assert after["versionNumber"] == queued[dropped]["versionNumber"] + 1, (
        f"version went {queued[dropped]['versionNumber']!r} -> {after['versionNumber']!r}")

    by_number = iot.describe_job_execution(jobId=job_id, thingName=dropped,
                                           executionNumber=number)["execution"]
    assert (by_number["status"], by_number["versionNumber"]) == ("CANCELED", after["versionNumber"]), (
        f"by execution number it reads {by_number['status']!r} v{by_number['versionNumber']!r}")

    other = iot.describe_job_execution(jobId=job_id, thingName=kept)["execution"]
    assert (other["status"], other["versionNumber"]) == ("QUEUED", queued[kept]["versionNumber"]), (
        f"the other target's execution moved to {other['status']!r} v{other['versionNumber']!r}")

    _poll(lambda: _for_thing(iot, dropped, "CANCELED"), lambda s: job_id in s,
          "the job under the thing's CANCELED executions")
    assert job_id not in _for_thing(iot, dropped, "QUEUED"), "the cancelled job is still listed QUEUED"
    _poll(lambda: _for_thing(iot, kept, "QUEUED"), lambda s: job_id in s,
          "the job under the untouched thing's QUEUED executions")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
