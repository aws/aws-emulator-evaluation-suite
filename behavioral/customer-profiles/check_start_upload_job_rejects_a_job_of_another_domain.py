"""start-upload-job-rejects-a-job-of-another-domain."""
from __future__ import annotations

import base64
import hashlib
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-upload-job-rejects-a-job-of-another-domain"
GROUP = "upload-jobs"
SERVICES = ["customer-profiles"]

_MAPPING = {
    "member_id": {"Source": "member_id", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
}


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _drop(call, *gone: str):
    """Run a delete; only the codes in ``gone`` mean there was nothing left to delete."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _put_csv(ctx, cp, domain: str, job: str, body: bytes) -> None:
    """PUT the job's CSV to the presigned URL with the SSE-C key the service handed out."""
    target = cp.get_upload_job_path(DomainName=domain, JobId=job)
    digest = base64.b64encode(hashlib.md5(base64.b64decode(target["ClientToken"])).digest())
    url, extra = ctx.endpoint_route(target["Url"])
    headers = {
        "x-amz-server-side-encryption-customer-algorithm": "AES256",
        "x-amz-server-side-encryption-customer-key": target["ClientToken"],
        "x-amz-server-side-encryption-customer-key-MD5": digest.decode(),
        **extra,
    }
    request = urllib.request.Request(url, data=body, method="PUT", headers=headers)
    with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as reply:
        assert reply.status == 200, f"the CSV upload answered HTTP {reply.status}"


_TERMINAL = {"SUCCEEDED", "PARTIALLY_SUCCEEDED", "FAILED", "STOPPED"}


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _settled_status(cp, domain: str, job: str, budget_s: float, cap_s: float) -> str:
    stop = time.monotonic() + budget_s
    while True:
        status = cp.get_upload_job(DomainName=domain, JobId=job)["Status"]
        if status in _TERMINAL:
            return status
        if time.monotonic() > stop:
            if budget_s < cap_s:
                raise TimeoutError(
                    f"the job was still {status!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"the job was still {status!r} {budget_s}s after StartUploadJob")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An upload job id is scoped to its domain: StartUploadJob names it under a second domain and
    is refused as not found, the job stays CREATED, and starting it under its own domain works.
    """
    cp = ctx.client("customer-profiles")
    home = ctx.unique_name("sim2real-cp-upa-")
    other = ctx.unique_name("sim2real-cp-upb-")
    for domain in (home, other):
        cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
        ctx.on_cleanup(_drop(lambda d=domain: cp.delete_domain(DomainName=d),
                             "ResourceNotFoundException"))

    job = cp.create_upload_job(
        DomainName=home, DisplayName="sim2real-members", Fields=_MAPPING, UniqueKey="member_id",
        DataExpiry=7,
    )["JobId"]
    _put_csv(ctx, cp, home, job, b"member_id\nM-90210\n")

    got = _refusal(lambda: cp.start_upload_job(DomainName=other, JobId=job))
    assert got == ("ResourceNotFoundException", f"Upload Job with Id {job} not found"), (
        f"starting the job under a domain that does not own it answered {got!r}"
    )

    status = cp.get_upload_job(DomainName=home, JobId=job)["Status"]
    assert status == "CREATED", f"after the refused start the job's status is {status!r}"
    missing = _refusal(lambda: cp.get_upload_job(DomainName=other, JobId=job))
    assert missing == ("ResourceNotFoundException", f"Upload Job with Id {job} not found"), (
        f"the second domain reads the job as {missing!r}"
    )

    cp.start_upload_job(DomainName=home, JobId=job)
    after = _settled_status(cp, home, job, _budget_s(ctx, 1800.0, 60), 1800.0)
    assert after == "SUCCEEDED", f"the job started under its own domain ended {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
