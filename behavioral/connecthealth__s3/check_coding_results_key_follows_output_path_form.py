"""coding-results-key-follows-output-path-form."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "coding-results-key-follows-output-path-form"
GROUP = "data-plane"
SERVICES = ["connecthealth", "s3"]

_JOB_WAIT_S = 600.0
_NOTE = (
    "Child brought in with a three day history of right ear pain and low grade fever. The right "
    "tympanic membrane is red and bulging; the left is normal. Started amoxicillin for ten days "
    "and acetaminophen as needed for pain."
)

# DomainId: a hai- or dom- prefix and lowercase alphanumerics, 20 to 25 characters in all.
_DOMAIN_ID = re.compile(r"(?:hai-|dom-)[a-z0-9]{16,21}")


def _started_job_id(ctx, domain_id: str, started: dict) -> str:
    """The jobId of a started job, held to its length bound and to the jobArn naming it."""
    job_id = started["jobId"]
    assert 1 <= len(job_id) <= 36, f"jobId is {len(job_id)} characters long"
    arn_form = (rf"arn:aws[-a-z]*:health-agent:{re.escape(ctx.region)}:{ctx.account}:"
                rf"domain/{re.escape(domain_id)}/medical-coding-job/{re.escape(job_id)}")
    assert re.fullmatch(arn_form, started["jobArn"]), (
        "jobArn does not name this region, account, domain and jobId"
    )
    return job_id


def _teardown(undo, *not_found: str):
    """A cleanup where only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge_bucket(s3, bucket: str) -> None:
    """Remove every object the check's bucket holds, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if batch:
            res = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
            if res.get("Errors"):
                raise AssertionError(f"objects left in the bucket: {res['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)


def _settled_job(ctx, ch, domain_id: str, job_id: str) -> dict:
    """Read the job until it reaches SUCCEEDED or FAILED."""
    left = ctx.time_left()
    cap = _JOB_WAIT_S if left is None else max(30.0, min(_JOB_WAIT_S, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        job = ch.get_medical_coding_job(domainId=domain_id, jobId=job_id)
        if job["jobStatus"] in ("SUCCEEDED", "FAILED"):
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job is still {job['jobStatus']!r} after {cap:.0f}s")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A coding job's results land at <s3OutputPath>/<jobId>/medical-codes.json whether the
    output path ends without a slash or names only the bucket, and the job's
    medicalCodingOutput.uri names exactly the object written.

    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/mc-outputs.html
    """
    ch = ctx.client("connecthealth")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-mcpath-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _purge_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    domain_id = ch.create_domain(
        name=ctx.unique_name("sim2real-xsvc-mcpath-"), tags={"sim2real": CHECK}
    )["domainId"]
    ctx.on_cleanup(_teardown(lambda d=domain_id: ch.delete_domain(domainId=d),
                             "ResourceNotFoundException"))
    assert _DOMAIN_ID.fullmatch(domain_id), f"domainId of length {len(domain_id)} is off its form"

    expected = set()
    job_ids = set()
    for path, key_prefix in ((f"s3://{bucket}/visits/ear", "visits/ear/"),
                             (f"s3://{bucket}", "")):
        started = ch.start_medical_coding_job(
            domainId=domain_id,
            text=_NOTE,
            encounterContext={"encounterType": "IN_PERSON", "afterHours": False},
            outputDataConfig={"s3OutputPath": path},
            clientToken=ctx.unique_name("path-"),
        )
        job_id = _started_job_id(ctx, domain_id, started)
        assert job_id not in job_ids, f"the job for {path!r} reused an earlier job's id"
        job_ids.add(job_id)
        job = _settled_job(ctx, ch, domain_id, job_id)
        assert job["jobStatus"] == "SUCCEEDED", (
            f"job for {path!r} ended {job['jobStatus']!r}: {job.get('statusDetails')!r}"
        )
        assert job["outputDataConfig"] == {"s3OutputPath": path}, (
            f"echoed outputDataConfig {job['outputDataConfig']!r} for {path!r}"
        )
        key = f"{key_prefix}{job_id}/medical-codes.json"
        want_uri = f"s3://{bucket}/{key}"
        got_uri = job["medicalCodingOutput"]["uri"]
        assert got_uri == want_uri, f"results uri {got_uri!r} != {want_uri!r} for {path!r}"
        parts = urlsplit(got_uri)
        body = json.loads(s3.get_object(Bucket=parts.netloc, Key=parts.path[1:])["Body"].read())
        assert isinstance(body.get("medicalCodes"), list) and body["medicalCodes"], (
            f"object at {key!r} carries no medicalCodes list: {sorted(body)!r}"
        )
        expected.add(key)

    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    stored = {o["Key"] for page in pages for o in page.get("Contents", [])}
    assert expected <= stored, f"listing lacks {sorted(expected - stored)!r}; holds {sorted(stored)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
