"""delete-job-empty-body-then-job-id-reusable."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-job-empty-body-then-job-id-reusable"
GROUP = "jobs"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _job_status(iot, job_id: str) -> str:
    """The job's status, or GONE once DescribeJob answers not-found."""
    try:
        return iot.describe_job(jobId=job_id)["job"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _wait_status(iot, job_id: str, want: str, budget_s: float = 240.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        got = _job_status(iot, job_id)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"job status stayed {got!r}, expected {want!r} within {budget_s}s")
        time.sleep(2)


def _force_delete(iot, job_id: str) -> None:
    """Delete the job and wait until it is gone, so the thing it targets outlives it."""
    if _job_status(iot, job_id) not in ("GONE", "DELETION_IN_PROGRESS"):
        iot.delete_job(jobId=job_id, force=True)
    _wait_status(iot, job_id, "GONE")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteJob on a canceled job answers 200 with an empty body, removes the job and its
    execution, and once deletion completes the same jobId creates a new, distinct job.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DeleteJob.html
    """
    iot = ctx.client("iot")
    thing = ctx.unique_name("sim2real-jobdel-")
    job_id = ctx.unique_name("sim2real-jobdel-")
    first_doc = {"step": "first", "marker": job_id}
    second_doc = {"step": "second", "marker": job_id}

    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    iot.create_job(
        jobId=job_id, targets=[thing_arn], document=json.dumps(first_doc),
        description="first", tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _force_delete(iot, job_id), "ResourceNotFoundException"))

    iot.cancel_job(jobId=job_id)
    _wait_status(iot, job_id, "CANCELED")

    wire: dict = {}

    def _capture(http_response, parsed, **_):
        wire["status"] = http_response.status_code
        wire["body"] = http_response.content
        wire["fields"] = sorted(k for k in parsed if k != "ResponseMetadata")

    iot.meta.events.register("after-call.iot.DeleteJob", _capture, unique_id=f"{CHECK}-capture")
    try:
        iot.delete_job(jobId=job_id)
    finally:
        iot.meta.events.unregister("after-call.iot.DeleteJob", unique_id=f"{CHECK}-capture")

    assert wire.get("status") == 200, f"DeleteJob answered HTTP {wire.get('status')!r}"
    assert wire.get("body") == b"", (
        f"DeleteJob returned a body of {len(wire.get('body') or b'')} byte(s): "
        f"{(wire.get('body') or b'')[:200]!r}, expected none"
    )
    assert wire.get("fields") == [], f"the parsed response carried fields {wire.get('fields')!r}"

    _wait_status(iot, job_id, "GONE")
    code, message = _refusal(lambda: iot.describe_job(jobId=job_id))
    assert code == "ResourceNotFoundException", f"describing the deleted job answered code {code!r}"
    assert message.startswith("Job ") and message.endswith(" cannot be found."), (
        f"describing the deleted job answered message {message!r}"
    )
    code, message = _refusal(lambda: iot.describe_job_execution(jobId=job_id, thingName=thing))
    assert code == "ResourceNotFoundException", (
        f"describing the deleted job's execution answered code {code!r}"
    )
    assert message.startswith("Job execution cannot be found as the Job ") and message.endswith(
        " does not exist."
    ), f"describing the deleted job's execution answered message {message!r}"

    iot.create_job(
        jobId=job_id, targets=[thing_arn], document=json.dumps(second_doc),
        description="second", tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    reborn = iot.describe_job(jobId=job_id)["job"]
    assert reborn["description"] == "second", (
        f"the reused jobId describes {reborn['description']!r}, expected the new job's 'second'"
    )
    assert reborn["status"] == "IN_PROGRESS", f"the new job's status is {reborn['status']!r}"
    stored = json.loads(iot.get_job_document(jobId=job_id)["document"])
    assert stored == second_doc, f"the reused jobId serves document {stored!r}, expected {second_doc!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
