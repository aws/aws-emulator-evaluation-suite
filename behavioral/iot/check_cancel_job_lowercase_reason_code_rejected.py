"""cancel-job-lowercase-reason-code-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-job-lowercase-reason-code-rejected"
GROUP = "job-lifecycle"
SERVICES = ["iot"]

_BAD_REASON = "operator_stop"
_GOOD_REASON = "OPERATOR_STOP"
_REASON_PATTERN = r"[\p{Upper}\p{Digit}_]+"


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


def _refusal(call) -> tuple:
    """(code, message) ``call`` is refused with; a success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 0.5
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _queued_status(iot, job_id: str, thing: str):
    """The execution's status, or None before the job has created it."""
    try:
        return iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_job(iot, job_id: str, budget_s: float) -> None:
    """Force-delete the job, then wait until it is no longer described."""
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            iot.describe_job(jobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job_id} still present {budget_s:.0f}s after DeleteJob")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CancelJob refuses a reasonCode outside upper-case letters, digits and underscores and leaves the
    job and its queued execution running; the same cancel with the upper-case code succeeds.
    """
    iot = ctx.client("iot")
    wait_s = max(60.0, min(180.0, ctx.time_left() / 5))

    thing = ctx.unique_name("sim2real-cjr-thing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    job_id = ctx.unique_name("sim2real-cjr-job-")
    iot.create_job(
        jobId=job_id, targets=[thing_arn], document=json.dumps({"step": "flush-cache"}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_job(iot, job_id, 120.0))
    _poll(lambda: _queued_status(iot, job_id, thing), lambda s: s == "QUEUED",
          "the execution reaching QUEUED", wait_s)

    got = _refusal(lambda: iot.cancel_job(jobId=job_id, reasonCode=_BAD_REASON))
    assert got == (
        "InvalidRequestException",
        f"1 validation error detected: Value '{_BAD_REASON}' at 'reasonCode' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_REASON_PATTERN}",
    ), (
        f"CancelJob with reasonCode {_BAD_REASON!r} answered {got!r}"
    )

    job = iot.describe_job(jobId=job_id)["job"]
    assert (job["status"], job.get("reasonCode")) == ("IN_PROGRESS", None), (
        f"after the refused cancel the job reads status {job['status']!r} "
        f"reasonCode {job.get('reasonCode')!r}"
    )
    left = iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]["status"]
    assert left == "QUEUED", f"after the refused cancel the execution reads {left!r}"

    iot.cancel_job(jobId=job_id, reasonCode=_GOOD_REASON)
    canceled = _poll(lambda: iot.describe_job(jobId=job_id)["job"],
                     lambda j: j["status"] == "CANCELED", "the job reaching CANCELED", wait_s)
    assert canceled.get("reasonCode") == _GOOD_REASON, (
        f"the canceled job carries reasonCode {canceled.get('reasonCode')!r}, expected {_GOOD_REASON!r}"
    )
    _poll(lambda: _queued_status(iot, job_id, thing), lambda s: s == "CANCELED",
          "the queued execution reaching CANCELED", wait_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
