"""coding-job-by-caller-without-bucket-access-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "coding-job-by-caller-without-bucket-access-rejected"
GROUP = "permissions"
SERVICES = ["connecthealth", "s3"]

_JOB_WAIT_S = 600.0
_S3_DENIAL = "Access denied to write S3 resource."
_CLINICAL_TEXT = (
    "Established patient seen for seasonal allergic rhinitis. Reports nasal congestion, "
    "clear rhinorrhea and itchy eyes each spring. Exam shows pale, boggy nasal turbinates. "
    "Started fluticasone nasal spray daily and advised saline rinses."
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


def _drop_role(iam, role: str) -> None:
    """Delete the role's inline policies, then the role."""
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _retry_denied(fn, attempts: int = 10):
    """Call ``fn``, retrying an access-denied answer while a new IAM grant propagates."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDenied", "AccessDeniedException") or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the retry loop ended without a result")


def _s3_refusal(fn, attempts: int = 8) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with once the role's own grant has propagated.

    A denial of the coding action itself is the role still propagating and is read again;
    an unexpected success raises.
    """
    delay = 2.0
    for attempt in range(attempts):
        try:
            got = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            code, message = err["Code"], err.get("Message", "")
            if code != "AccessDeniedException" or message == _S3_DENIAL or attempt == attempts - 1:
                return code, message
        else:
            raise AssertionError(f"the call was expected to be refused but returned {got!r}")
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the refusal loop ended without a result")


def _settled_job(ctx, coder, domain_id: str, job_id: str) -> dict:
    """Read the job until it reaches SUCCEEDED or FAILED."""
    left = ctx.time_left()
    cap = _JOB_WAIT_S if left is None else max(30.0, min(_JOB_WAIT_S, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        job = coder.get_medical_coding_job(domainId=domain_id, jobId=job_id)
        if job["jobStatus"] in ("SUCCEEDED", "FAILED"):
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job is still {job['jobStatus']!r} after {cap:.0f}s")
        time.sleep(2.0)


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _role_policy(iam, role: str, domain_arn: str, partition: str, bucket: str,
                 bucket_access: bool) -> None:
    """The coding actions on the domain, and access to the check's bucket when asked for."""
    statements = [{
        "Effect": "Allow",
        "Action": ["health-agent:StartMedicalCodingJob", "health-agent:GetMedicalCodingJob"],
        "Resource": [domain_arn, f"{domain_arn}/medical-coding-job/*"],
    }]
    if bucket_access:
        statements.append({
            "Effect": "Allow",
            "Action": "s3:*",
            "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
        })
    doc = {"Version": "2012-10-17", "Statement": statements}
    iam.put_role_policy(RoleName=role, PolicyName="coding-output", PolicyDocument=json.dumps(doc))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A caller with no access to the output bucket is refused by StartMedicalCodingJob with
    AccessDeniedException and nothing is written; a twin caller with access gets its results
    file, and once the first caller is granted access its identical call succeeds the same way.

    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/mc-getting-started.html
    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/mc-inputs.html
    """
    ch = ctx.client("connecthealth")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-xsvc-mcacc-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _purge_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    domain = ch.create_domain(name=ctx.unique_name("sim2real-xsvc-mcacc-"), tags={"sim2real": CHECK})
    domain_id, domain_arn = domain["domainId"], domain["arn"]
    ctx.on_cleanup(_teardown(lambda d=domain_id: ch.delete_domain(domainId=d),
                             "ResourceNotFoundException"))
    assert _DOMAIN_ID.fullmatch(domain_id), f"domainId of length {len(domain_id)} is off its form"
    arn_match = re.fullmatch(
        rf"arn:(aws[-a-z]*):health-agent:{re.escape(ctx.region)}:{ctx.account}:"
        rf"domain/{re.escape(domain_id)}",
        domain_arn,
    )
    assert arn_match, "domain arn does not name this region, account and domainId"
    partition = arn_match.group(1)

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    roles = {}
    for label, access in (("full", True), ("bare", False)):
        name = ctx.unique_name(f"sim2real-xsvc-mc{label}-")[:64]
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda r=name: _drop_role(iam, r), "NoSuchEntity"))
        _role_policy(iam, name, domain_arn, partition, bucket, access)
        roles[label] = (name, arn)

    def coder_for(label: str):
        creds = _retry_denied(lambda: sts.assume_role(
            RoleArn=roles[label][1], RoleSessionName=f"coding-{label}", DurationSeconds=3600,
        ))["Credentials"]
        return ctx.client("connecthealth", creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        })

    def start(coder, prefix: str, token: str) -> dict:
        return coder.start_medical_coding_job(
            domainId=domain_id,
            text=_CLINICAL_TEXT,
            encounterContext={"encounterType": "IN_PERSON", "afterHours": False},
            outputDataConfig={"s3OutputPath": f"s3://{bucket}/{prefix}"},
            clientToken=token,
        )

    # Positive control: the twin caller that holds access to the bucket.
    full = coder_for("full")
    control = _retry_denied(lambda: start(full, "twin/", ctx.unique_name("twin-")))
    control_id = _started_job_id(ctx, domain_id, control)
    control_job = _settled_job(ctx, full, domain_id, control_id)
    assert control_job["jobStatus"] == "SUCCEEDED", (
        f"control job ended {control_job['jobStatus']!r}: {control_job.get('statusDetails')!r}"
    )
    twin_keys = _keys_under(s3, bucket, "twin/")
    assert twin_keys == [f"twin/{control_id}/medical-codes.json"], (
        f"control prefix holds {twin_keys!r}"
    )

    # The one break: this caller holds no S3 permission on the bucket.
    bare = coder_for("bare")
    token = ctx.unique_name("bare-")
    refused = _s3_refusal(lambda: start(bare, "bare/", token))
    assert refused == ("AccessDeniedException", _S3_DENIAL), f"refusal was {refused!r}"
    stray = _keys_under(s3, bucket, "bare/")
    assert stray == [], f"a refused request still wrote {stray!r}"

    # Restore: grant the same bucket access; the identical request now runs.
    _role_policy(iam, roles["bare"][0], domain_arn, partition, bucket, True)
    restored = _retry_denied(lambda: start(bare, "bare/", token))
    restored_id = _started_job_id(ctx, domain_id, restored)
    assert restored_id != control_id, "the granted caller's job reused the control job's id"
    restored_job = _settled_job(ctx, bare, domain_id, restored_id)
    assert restored_job["jobStatus"] == "SUCCEEDED", (
        f"job after the grant ended {restored_job['jobStatus']!r}: "
        f"{restored_job.get('statusDetails')!r}"
    )
    want_uri = f"s3://{bucket}/bare/{restored_id}/medical-codes.json"
    got_uri = restored_job["medicalCodingOutput"]["uri"]
    assert got_uri == want_uri, f"results uri {got_uri!r} != {want_uri!r}"
    written = _keys_under(s3, bucket, "bare/")
    assert written == [f"bare/{restored_id}/medical-codes.json"], (
        f"prefix holds {written!r} after the grant"
    )
    body = json.loads(s3.get_object(Bucket=bucket, Key=written[0])["Body"].read())
    assert isinstance(body.get("medicalCodes"), list) and body["medicalCodes"], (
        f"results file carries no medicalCodes list: {sorted(body)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
