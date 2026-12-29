"""profile-revocation-splits-packages-at-effective-time-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-revocation-splits-packages-at-effective-time-rejected"
GROUP = "code-signing"
SERVICES = ["lambda", "signer"]

_PLATFORM = "AWSLambda-SHA384-ECDSA"
_TAG = {"sim2real": "profile-revocation-effective-time"}
_GAP_S = 3


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _package(marker: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", f"def handler(event, context):\n    return {{'build': {marker!r}}}\n")
    return buf.getvalue()


def _sha(blob: bytes) -> str:
    return base64.b64encode(hashlib.sha256(blob).digest()).decode()


def _retire_profile(signer, name: str, version: str, job_ids: list) -> None:
    """Revoke every signature the profile made, cancel the profile, then revoke it.

    A revoked profile can no longer be canceled, so the cancel comes first.
    """
    for job_id in job_ids:
        job = signer.describe_signing_job(jobId=job_id)
        if "revocationRecord" not in job:
            signer.revoke_signature(jobId=job_id, reason="end of check")
    status = signer.get_signing_profile(profileName=name)["status"]
    if status == "Active":
        signer.cancel_signing_profile(profileName=name)
    if status != "Revoked":
        signer.revoke_signing_profile(
            profileName=name, profileVersion=version, reason="end of check",
            effectiveTime=datetime.now(timezone.utc) - timedelta(minutes=1),
        )


def _sign(signer, s3, bucket: str, key: str, blob: bytes, profile: str, job_ids: list) -> tuple:
    """Sign ``blob`` from the versioned bucket; returns (job id, signed bytes)."""
    version = s3.put_object(Bucket=bucket, Key=f"in/{key}", Body=blob)["VersionId"]
    job_id = signer.start_signing_job(
        source={"s3": {"bucketName": bucket, "key": f"in/{key}", "version": version}},
        destination={"s3": {"bucketName": bucket, "prefix": f"out/{key}-"}},
        profileName=profile,
    )["jobId"]
    job_ids.append(job_id)
    deadline = time.monotonic() + 120
    while True:
        job = signer.describe_signing_job(jobId=job_id)
        if job["status"] == "Succeeded":
            signed_key = job["signedObject"]["s3"]["key"]
            return job_id, s3.get_object(Bucket=bucket, Key=signed_key)["Body"].read()
        assert job["status"] != "Failed", f"signing job failed: {job.get('statusReason')!r}"
        assert time.monotonic() < deadline, f"signing job still {job['status']!r} after 120s"
        time.sleep(2)


def _await_revoked(signer, entity: str, profile_version_arn: str, job_id: str,
                   signed_at) -> None:
    """Poll GetRevocationStatus until Signer lists ``entity`` revoked for the given signature."""
    account_head = profile_version_arn.split(":/signing-profiles/")[0]
    query = dict(
        signatureTimestamp=signed_at, platformId=_PLATFORM,
        profileVersionArn=profile_version_arn,
        jobArn=f"{account_head}:/signing-jobs/{job_id}", certificateHashes=["0" * 64],
    )
    deadline = time.monotonic() + 60
    while True:
        listed = signer.get_revocation_status(**query)["revokedEntities"]
        if entity in listed:
            return
        assert time.monotonic() < deadline, (
            f"Signer did not list the revoked entity within 60s; revokedEntities={listed!r}"
        )
        time.sleep(2)


def _await_signer_clock_past(signer, job_id: str) -> None:
    """Poll the job until Signer's own Date header is _GAP_S whole seconds past its completedAt.

    The late job then starts far enough after it for a whole-second effective time between them.
    """
    deadline = time.monotonic() + 60
    while True:
        job = signer.describe_signing_job(jobId=job_id)
        now = parsedate_to_datetime(job["ResponseMetadata"]["HTTPHeaders"]["date"])
        if now >= job["completedAt"] + timedelta(seconds=_GAP_S):
            return
        assert time.monotonic() < deadline, (
            f"Signer's clock {now!r} did not pass completedAt {job['completedAt']!r} within 60s"
        )
        time.sleep(1)


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            assert not errors, f"object versions not deleted: {errors[:3]!r}"
    s3.delete_bucket(Bucket=bucket)


def _invoke_build(lam, name: str) -> object:
    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    body = resp["Payload"].read()
    assert "FunctionError" not in resp, f"invoke failed: {resp.get('FunctionError')!r} {body!r}"
    return json.loads(body).get("build")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A profile revoked from a past effective time makes Lambda refuse a package that profile
    signed after that time, while a package it signed before that time still deploys and runs.

    Reference: https://docs.aws.amazon.com/signer/latest/developerguide/revocation.html
    """
    signer = ctx.client("signer")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-xsvc-pre-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    profile = ctx.unique_name("sim2real_xsvc_pre_").replace("-", "_")[:64]
    put = signer.put_signing_profile(profileName=profile, platformId=_PLATFORM, tags=_TAG)
    job_ids: list = []
    ctx.on_cleanup(lambda: _retire_profile(signer, profile, put["profileVersion"], job_ids))

    csc_arn = lam.create_code_signing_config(
        Description="sim2real profile revocation effective time",
        AllowedPublishers={"SigningProfileVersionArns": [put["profileVersionArn"]]},
        CodeSigningPolicies={"UntrustedArtifactOnDeployment": "Enforce"},
    )["CodeSigningConfig"]["CodeSigningConfigArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_code_signing_config(CodeSigningConfigArn=csc_arn),
                             "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-xsvc-pre-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "profile-revocation"}]
                               )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    _, first_pkg = _sign(signer, s3, bucket, "first.zip", _package("first"),
                                 profile, job_ids)
    second_job, second_pkg = _sign(signer, s3, bucket, "second.zip", _package("second"),
                                   profile, job_ids)

    fn = ctx.unique_name("sim2real-xsvc-pre-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": first_pkg}, CodeSigningConfigArn=csc_arn, Timeout=10,
                Tags=_TAG,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is refused until IAM propagates it to Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    assert _invoke_build(lam, fn) == "first", "the first signed package is not what runs"

    _await_signer_clock_past(signer, second_job)
    late_job, late_pkg = _sign(signer, s3, bucket, "late.zip", _package("late"),
                               profile, job_ids)

    signed_before = signer.describe_signing_job(jobId=second_job)["completedAt"]
    signed_after = signer.describe_signing_job(jobId=late_job)["createdAt"]
    assert signed_before < signed_after, (
        f"the late job's createdAt {signed_after!r} is not after the second job's "
        f"completedAt {signed_before!r}"
    )
    effective = (signed_before + (signed_after - signed_before) / 2).replace(microsecond=0)
    signer.revoke_signing_profile(profileName=profile, profileVersion=put["profileVersion"],
                                  reason="key rotated", effectiveTime=effective)
    revoked = signer.get_signing_profile(profileName=profile)
    assert revoked["status"] == "Revoked", f"profile status after revocation: {revoked['status']!r}"
    assert revoked["revocationRecord"]["revocationEffectiveFrom"] == effective, (
        f"revocationEffectiveFrom is {revoked['revocationRecord']['revocationEffectiveFrom']!r}, "
        f"expected {effective!r}"
    )
    _await_revoked(signer, put["profileVersionArn"], put["profileVersionArn"], late_job,
                   signer.describe_signing_job(jobId=late_job)["completedAt"])

    code, message = _refusal(lambda: lam.update_function_code(FunctionName=fn, ZipFile=late_pkg))
    assert code == "CodeVerificationFailedException", f"late package refused with {code!r}"
    expected = (
        "Lambda cannot deploy the function. The signature for the function or layer code was "
        f"manually revoked. Check the provided signature for {fn_arn}."
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    held = lam.get_function_configuration(FunctionName=fn)
    assert held["CodeSha256"] == _sha(first_pkg), (
        f"CodeSha256 moved to {held['CodeSha256']!r} although the late package was refused"
    )
    assert _invoke_build(lam, fn) == "first", "the refused late package is running"

    lam.update_function_code(FunctionName=fn, ZipFile=second_pkg)
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    earlier = lam.get_function_configuration(FunctionName=fn)
    assert earlier["LastUpdateStatus"] == "Successful", (
        f"the package signed before the effective time ended {earlier['LastUpdateStatus']!r}"
    )
    assert earlier["CodeSha256"] == _sha(second_pkg), (
        f"CodeSha256 is {earlier['CodeSha256']!r}, not the earlier-signed package's hash"
    )
    assert _invoke_build(lam, fn) == "second", "the earlier-signed package is not what runs"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
