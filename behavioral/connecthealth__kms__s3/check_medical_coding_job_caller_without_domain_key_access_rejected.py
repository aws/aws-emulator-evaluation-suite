"""medical-coding-job-caller-without-domain-key-access-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "medical-coding-job-caller-without-domain-key-access-rejected"
GROUP = "overly_permissive"
SERVICES = ["connecthealth", "kms", "s3"]

_CHART = (
    "New patient with acute low back pain after lifting boxes three days ago. No numbness, "
    "weakness or bladder changes. Paraspinal tenderness on exam, straight leg raise negative. "
    "Advised ibuprofen 400 mg as needed, heat and gentle activity. Follow up in two weeks."
)
_ENCOUNTER = {"encounterType": "IN_PERSON", "encounterReason": "Back pain", "afterHours": False}
_PATIENT = {"sex": "UNKNOWN", "status": "NEW", "dateOfBirth": "1979-11-30"}
_DOMAIN_ID = re.compile(r"(hai-|dom-)[a-z0-9]{16,21}")
_JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SETTLING = {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
             "UnrecognizedClientException"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the resource's own not-found raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was expected to be refused, it returned {out!r}")


def _settled(call):
    """Run ``call``, retrying at most ten times with backoff while new IAM state propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _SETTLING or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("the call never ran")


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; a key already pending deletion is accepted only on a read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            out = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
            if out.get("Errors"):
                raise AssertionError(f"objects left in the bucket: {out['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_domain(ctx, ch, domain_id: str) -> None:
    """Delete the domain and wait until GetDomain no longer finds it, so its key outlives it."""
    ch.delete_domain(domainId=domain_id)
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 30.0)))
    while True:
        try:
            ch.get_domain(domainId=domain_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {domain_id!r} still readable after its delete")
        time.sleep(2.0)


def _caller(ctx, iam, sts, label: str, statements: list):
    """A connecthealth client acting as a new role whose only inline policy is ``statements``."""
    role = ctx.unique_name(f"sim2real-xsvc-mc{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="coding-caller", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="coding-caller"), "NoSuchEntity"))
    session = _settled(lambda: sts.assume_role(RoleArn=arn, RoleSessionName="coder",
                                               DurationSeconds=900))
    keys = session["Credentials"]
    return ctx.client("connecthealth", creds={"aws_access_key_id": keys["AccessKeyId"],
                                              "aws_secret_access_key": keys["SecretAccessKey"],
                                              "aws_session_token": keys["SessionToken"]})


def _keys_under(s3, bucket: str, prefix: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return [o["Key"] for page in pages for o in page.get("Contents", [])]


def _versions_under(s3, bucket: str, prefix: str) -> tuple[list, list]:
    """Keys of every object version and every delete marker under ``prefix``."""
    versions, markers = [], []
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=prefix)
    for page in pages:
        versions += [v["Key"] for v in page.get("Versions", [])]
        markers += [m["Key"] for m in page.get("DeleteMarkers", [])]
    return versions, markers


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a domain with a customer managed key, a caller who may write the output but not use the
    key is refused StartMedicalCodingJob and nothing is written; the same caller with key access
    gets its codes.

    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/mc-getting-started.html
    """
    ch = ctx.client("connecthealth")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-xsvc-mcdeny-").lower()
    made = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**made)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    # versioning keeps a trace of an object that is written and then deleted
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key_arn = kms.create_key(Description=f"sim2real {CHECK}",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _schedule_key_deletion(kms, key_arn), "NotFoundException"))

    domain_id = ch.create_domain(name=ctx.unique_name("sim2real-xsvc-mcdeny-"), kmsKeyArn=key_arn,
                                 tags={"sim2real": CHECK})["domainId"]
    ctx.on_cleanup(_teardown(lambda: _drop_domain(ctx, ch, domain_id), "ResourceNotFoundException"))
    assert _DOMAIN_ID.fullmatch(domain_id), (
        f"CreateDomain returned a domainId off the model pattern: {domain_id!r}"
    )
    domain_arn = f"arn:aws:health-agent:{ctx.region}:{ctx.account}:domain/{domain_id}"

    base = [
        {"Effect": "Allow", "Action": ["health-agent:StartMedicalCodingJob",
                                       "health-agent:GetMedicalCodingJob", "health-agent:GetDomain"],
         "Resource": [domain_arn, f"{domain_arn}/medical-coding-job/*"]},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
    ]
    key_use = {"Effect": "Allow", "Resource": key_arn, "Action": [
        "kms:CreateGrant", "kms:Decrypt", "kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKey",
        "kms:GenerateDataKeyWithoutPlaintext", "kms:ListGrants"]}
    keyless = _caller(ctx, iam, sts, "nokey", base)
    keyed = _caller(ctx, iam, sts, "key", [*base, key_use])

    # both callers' health-agent permissions are in effect before the refusal is read
    for client in (keyless, keyed):
        got = _settled(lambda c=client: c.get_domain(domainId=domain_id))
        assert got["domainId"] == domain_id, f"GetDomain answered for {got['domainId']!r}"

    request = {"domainId": domain_id, "text": _CHART, "encounterContext": _ENCOUNTER,
               "patientContext": _PATIENT}
    code, message = _refused(lambda: keyless.start_medical_coding_job(
        **request, outputDataConfig={"s3OutputPath": f"s3://{bucket}/refused/"},
        clientToken=ctx.unique_name("sim2real-xsvc-mctok-")))
    assert code == "AccessDeniedException", f"refusal code {code!r} ({message!r})"
    assert message == "Access denied to KMS key for customer.", f"refusal message {message!r}"
    # before the control starts, nothing anywhere in the bucket is from the refused request
    assert _versions_under(s3, bucket, "") == ([], []), "the refused request wrote to the bucket"

    started = time.monotonic()
    job_id = _settled(lambda: keyed.start_medical_coding_job(
        **request, outputDataConfig={"s3OutputPath": f"s3://{bucket}/allowed/"},
        clientToken=ctx.unique_name("sim2real-xsvc-mctok-")))["jobId"]
    assert _JOB_ID.fullmatch(job_id), (
        f"StartMedicalCodingJob returned a jobId off the UUID form: {job_id!r}"
    )
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(60.0, min(600.0, left - 150.0)))
    while True:
        job = keyed.get_medical_coding_job(domainId=domain_id, jobId=job_id)
        if job["jobStatus"] in ("SUCCEEDED", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"control job still {job['jobStatus']!r} at the deadline")
        time.sleep(2.0)
    latency = time.monotonic() - started
    want_arn = f"{domain_arn}/medical-coding-job/{job_id}"
    assert job["jobArn"] == want_arn, "GetMedicalCodingJob jobArn does not name the domain and job"
    assert job["jobStatus"] == "SUCCEEDED", (
        f"control job ended {job['jobStatus']!r}: {job.get('statusDetails')!r}"
    )
    written = _keys_under(s3, bucket, "allowed/")
    assert written == [f"allowed/{job_id}/medical-codes.json"], f"control wrote {written!r}"

    # a wait for a negative: the refused request started before the control did, so its output,
    # if any, is held absent for three times the control's measured latency
    window_end = time.monotonic() + max(10.0, 3.0 * latency)
    seen: list = []
    pause = 2.0
    while True:
        seen = _keys_under(s3, bucket, "refused/")
        if seen or time.monotonic() >= window_end:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    assert seen == [], f"the refused request still wrote {seen!r}"

    # versioning keeps any object written under refused/ and deleted again in the window
    versions, markers = _versions_under(s3, bucket, "refused/")
    assert versions == [], f"versions under the refused path {versions!r}"
    assert markers == [], f"objects written and deleted under the refused path {markers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
