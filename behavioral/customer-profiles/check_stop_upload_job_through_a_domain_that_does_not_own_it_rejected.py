"""stop-upload-job-through-a-domain-that-does-not-own-it-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-upload-job-through-a-domain-that-does-not-own-it-rejected"
GROUP = "upload-jobs"
SERVICES = ["customer-profiles"]

_JOB_ID = re.compile(r"[a-f0-9]{32}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _job_ids(cp, domain: str) -> set[str]:
    """Every JobId ListUploadJobs pages out for ``domain``."""
    ids: set[str] = set()
    token = None
    while True:
        kw = {"NextToken": token} if token else {}
        page = cp.list_upload_jobs(DomainName=domain, MaxResults=100, **kw)
        ids |= {j["JobId"] for j in page.get("Items", [])}
        token = page.get("NextToken")
        if not token:
            return ids


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An upload job is scoped to the domain that created it: StopUploadJob and GetUploadJob through
    a second domain answer ResourceNotFoundException, and the job stays CREATED in its own domain.
    """
    cp = ctx.client("customer-profiles")
    home = ctx.unique_name("sim2real-cp-home-")
    other = ctx.unique_name("sim2real-cp-othr-")

    cp.create_domain(DomainName=home, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=home), "ResourceNotFoundException"))
    cp.create_domain(DomainName=other, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=other), "ResourceNotFoundException"))

    job_id = cp.create_upload_job(
        DomainName=home,
        DisplayName="sim2real loyalty roster",
        Fields={"member": {"Source": "member", "Target": "_profile.AccountNumber", "ContentType": "STRING"}},
        UniqueKey="member",
        DataExpiry=7,
    )["JobId"]
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), "CreateUploadJob returned a JobId outside [a-f0-9]{32}"

    own = cp.get_upload_job(DomainName=home, JobId=job_id)
    assert (own["JobId"], own["Status"]) == (job_id, "CREATED"), (
        f"the home domain reads its new job as {(own.get('JobId'), own.get('Status'))!r}"
    )

    stopped = _refusal(lambda: cp.stop_upload_job(DomainName=other, JobId=job_id))
    assert stopped == ("ResourceNotFoundException", f"Upload Job with Id {job_id} not found"), (
        f"stopping the job through the domain that does not own it answered {stopped!r}"
    )
    read = _refusal(lambda: cp.get_upload_job(DomainName=other, JobId=job_id))
    assert read == ("ResourceNotFoundException", f"Upload Job with Id {job_id} not found"), (
        f"reading the job through the domain that does not own it answered {read!r}"
    )

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while job_id not in _job_ids(cp, home) and time.monotonic() < deadline:
        time.sleep(2)
    assert job_id in _job_ids(cp, home), "the home domain's ListUploadJobs omits its own upload job"
    assert job_id not in _job_ids(cp, other), "the second domain lists the home domain's upload job"

    home_stop = _refusal(lambda: cp.stop_upload_job(DomainName=home, JobId=job_id))
    assert home_stop == ("BadRequestException", "Job is not in progress and cannot be stopped"), (
        f"stopping the never-started job in its own domain answered {home_stop!r}"
    )
    after = cp.get_upload_job(DomainName=home, JobId=job_id)
    assert after["Status"] == "CREATED", f"after both refused stops the job reads {after['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
