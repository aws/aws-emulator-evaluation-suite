"""cancel-job-execution-stale-expected-version-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-job-execution-stale-expected-version-rejected"
GROUP = "jobs"
SERVICES = ["iot"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_or_raise(undo, missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _execution(iot, job_id: str, thing: str, budget_s: float = 60.0) -> dict:
    """The thing's execution of the job, once the job has fanned out to it."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"no execution for the target within {budget_s:.0f}s") from exc
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CancelJobExecution with an expectedVersion other than the execution's version is refused with
    VersionConflictException and leaves it QUEUED; the current version cancels it and advances it.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_CancelJobExecution.html
    """
    iot = ctx.client("iot")
    thing = ctx.unique_name("sim2real-jobver-dev-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_gone_or_raise(lambda: iot.delete_thing(thingName=thing),
                                  "ResourceNotFoundException"))
    thing_arn = iot.describe_thing(thingName=thing)["thingArn"]

    job_id = ctx.unique_name("sim2real-jobver-")
    iot.create_job(jobId=job_id, targets=[thing_arn],
                   document=json.dumps({"step": "rotate-credentials"}),
                   tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_or_raise(lambda: iot.delete_job(jobId=job_id, force=True),
                                  "ResourceNotFoundException"))

    before = _execution(iot, job_id, thing)
    version = before["versionNumber"]
    assert before["status"] == "QUEUED", f"a fresh execution is {before['status']!r}, not QUEUED"

    wrong = version + 3
    got = _refusal(lambda: iot.cancel_job_execution(
        jobId=job_id, thingName=thing, expectedVersion=wrong, statusDetails={"by": "operator"}))
    assert got == ("VersionConflictException",
                   f"Expected version {wrong} but found version {version}"), f"refusal was {got!r}"

    held = iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]
    assert (held["status"], held["versionNumber"], held["statusDetails"]) == (
        "QUEUED", version, {}), (
        f"after the refused cancel the execution is {held['status']!r} at version "
        f"{held['versionNumber']!r} with details {held['statusDetails']!r}")

    iot.cancel_job_execution(jobId=job_id, thingName=thing, expectedVersion=version,
                             statusDetails={"by": "operator"})
    done = iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]
    assert (done["status"], done["versionNumber"]) == ("CANCELED", version + 1), (
        f"the matching cancel left status {done['status']!r} at version {done['versionNumber']!r}")
    assert done.get("statusDetails") == {"detailsMap": {"by": "operator"}}, (
        f"statusDetails {done.get('statusDetails')!r} are not the ones the cancel sent")

    got = _refusal(lambda: iot.cancel_job_execution(
        jobId=job_id, thingName=thing, expectedVersion=version))
    assert got == ("VersionConflictException",
                   f"Expected version {version} but found version {version + 1}"), (
        f"a cancel naming the pre-cancel version was answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
