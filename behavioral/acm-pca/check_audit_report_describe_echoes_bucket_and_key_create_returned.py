"""audit-report-describe-echoes-bucket-and-key-create-returned."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "audit-report-describe-echoes-bucket-and-key-create-returned"
GROUP = "audit"
SERVICES = ["acm-pca"]

_ROOT = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _report_bucket(ctx, s3) -> str:
    """A bucket whose policy lets the CA service write reports for this account only."""
    bucket = ctx.unique_name("sim2real-pca-audit")[:63].lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_drop(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "acm-pca.amazonaws.com"},
            "Action": ["s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl",
                       "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    return bucket


def _state(pca, arn: str) -> str:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"]["Status"]


def _settle(pca, arn: str, want: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    seen = _state(pca, arn)
    while seen != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"CA stayed {seen!r}, expected {want!r}")
        time.sleep(2)
        seen = _state(pca, arn)


def _not_in_progress(fn, budget_s: float = 120.0):
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RequestInProgressException":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(2)


def _close_ca(pca, arn: str) -> None:
    state = _state(pca, arn)
    if state == "DELETED":
        return
    if state == "ACTIVE":
        pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DescribeCertificateAuthorityAuditReport names the bucket the report was requested into and
    the key create returned, audit-report/<CA id>/<report id>.json, and the object is there.
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    bucket = _report_bucket(ctx, s3)

    arn = pca.create_certificate_authority(
        CertificateAuthorityType="ROOT",
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": "SHA256WITHECDSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-auditrel")[:60]},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _close_ca(pca, a), "ResourceNotFoundException"))
    ca_shape = (
        rf"arn:aws:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/{_UUID}"
    )
    assert re.fullmatch(ca_shape, arn), (
        "create returned a CA ARN that is not arn:aws:acm-pca:<region>:<account>:"
        f"certificate-authority/<uuid> ({len(arn)} characters)"
    )
    _settle(pca, arn, "PENDING_CERTIFICATE")

    csr = _not_in_progress(lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=arn))
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=csr["Csr"].encode(), SigningAlgorithm="SHA256WITHECDSA",
        TemplateArn=_ROOT, Validity={"Value": 1, "Type": "YEARS"},
    )["CertificateArn"]
    assert re.fullmatch(rf"{re.escape(arn)}/certificate/[0-9a-f]{{32}}", root_arn), (
        f"issue returned a certificate ARN that is not <CA ARN>/certificate/<32 hex> "
        f"({len(root_arn)} characters)"
    )
    root_pem = _not_in_progress(
        lambda: pca.get_certificate(CertificateAuthorityArn=arn, CertificateArn=root_arn)
    )["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=root_pem.encode()
    )
    _settle(pca, arn, "ACTIVE")

    requested_at = datetime.now(timezone.utc)
    created = _not_in_progress(lambda: pca.create_certificate_authority_audit_report(
        CertificateAuthorityArn=arn, S3BucketName=bucket, AuditReportResponseFormat="JSON"))
    report_id, key = created["AuditReportId"], created["S3Key"]
    assert re.fullmatch(_UUID, report_id), (
        f"create returned an AuditReportId of {len(report_id)} characters, not a lowercase UUID"
    )
    ca_id = arn.rsplit("/", 1)[1]
    assert key == f"audit-report/{ca_id}/{report_id}.json", (
        f"create returned key {key!r}; expected audit-report/<CA id>/<report id>.json"
    )

    deadline = time.monotonic() + 240
    while True:
        report = pca.describe_certificate_authority_audit_report(
            CertificateAuthorityArn=arn, AuditReportId=report_id)
        if report["AuditReportStatus"] == "SUCCESS":
            break
        assert report["AuditReportStatus"] != "FAILED", "the audit report ended FAILED"
        if time.monotonic() > deadline:
            raise AssertionError(f"report still {report['AuditReportStatus']!r} after 240 s")
        time.sleep(2)
    assert report["S3BucketName"] == bucket, (
        f"describe names bucket {report['S3BucketName']!r}, the report was requested into {bucket!r}"
    )
    assert report["S3Key"] == key, f"describe names key {report['S3Key']!r}, create returned {key!r}"
    made = report.get("CreatedAt")
    assert isinstance(made, datetime), f"describe CreatedAt is {type(made).__name__}, not a timestamp"
    assert made >= requested_at - timedelta(seconds=30), (
        f"describe CreatedAt {made.isoformat()} precedes the create request at "
        f"{requested_at.isoformat()}"
    )

    entries = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    listed = [e.get("certificateArn") for e in entries]
    assert root_arn in listed, (
        f"the report at the described key lists {len(listed)} certificate(s), not the CA's own"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
