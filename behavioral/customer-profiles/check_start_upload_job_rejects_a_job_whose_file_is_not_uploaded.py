"""start-upload-job-rejects-a-job-whose-file-is-not-uploaded."""
from __future__ import annotations

import base64
import hashlib
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-upload-job-rejects-a-job-whose-file-is-not-uploaded"
GROUP = "upload-jobs"
SERVICES = ["customer-profiles"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the start was expected to be refused, but it returned {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send_csv(ctx, cp, domain, job_id, rows: str) -> int:
    """PUT ``rows`` to the job's upload URL with the SSE-C key the service handed out."""
    target = cp.get_upload_job_path(DomainName=domain, JobId=job_id)
    secret = base64.b64decode(target["ClientToken"])
    request = urllib.request.Request(
        ctx.endpoint_url(target["Url"]),
        data=rows.encode(),
        method="PUT",
        headers={
            "x-amz-server-side-encryption-customer-algorithm": "AES256",
            "x-amz-server-side-encryption-customer-key": target["ClientToken"],
            "x-amz-server-side-encryption-customer-key-MD5": base64.b64encode(hashlib.md5(secret).digest()).decode(),
        },
    )
    with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as reply:
        return reply.status


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """StartUploadJob on a job whose CSV was never uploaded is refused and the job stays CREATED;
    after the file is PUT to the job's upload URL, the identical start moves the job on.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cp-nofile-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=2, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    job_id = cp.create_upload_job(
        DomainName=domain,
        DisplayName="members-import",
        Fields={"mail": {"Source": "mail", "Target": "_profile.EmailAddress", "ContentType": "EMAIL_ADDRESS"}},
        UniqueKey="mail",
    )["JobId"]

    code, message = _refusal(lambda: cp.start_upload_job(DomainName=domain, JobId=job_id))
    assert code == "BadRequestException", f"starting a job with no uploaded file answered {code!r}"
    assert message.removesuffix(job_id) == "Cannot Start import job. No file uploaded for import job ", (
        f"the refusal of a job with no uploaded file reads {message!r}, not one naming that job"
    )
    status = cp.get_upload_job(DomainName=domain, JobId=job_id)["Status"]
    assert status == "CREATED", f"the refused start left the job {status!r}, not CREATED"

    sent = _send_csv(ctx, cp, domain, job_id, "mail\nmember-one@example.com\n")
    assert sent in (200, 201, 204), f"the CSV PUT to the upload URL answered HTTP {sent}"

    cp.start_upload_job(DomainName=domain, JobId=job_id)
    deadline = time.monotonic() + 120
    while True:
        status = cp.get_upload_job(DomainName=domain, JobId=job_id)["Status"]
        if status == "SUCCEEDED":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the one-row job was {status!r}, not SUCCEEDED, 120s after its start")
        time.sleep(2)
    stats = cp.get_upload_job(DomainName=domain, JobId=job_id).get("ResultsSummary", {})
    assert stats.get("CreatedRecords") == 1 and stats.get("FailedRecords", 0) == 0, (
        f"the one-row import summarised as {stats!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
