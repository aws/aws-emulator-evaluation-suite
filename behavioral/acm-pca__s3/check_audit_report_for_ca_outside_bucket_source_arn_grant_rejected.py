"""audit-report-for-ca-outside-bucket-source-arn-grant-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "audit-report-for-ca-outside-bucket-source-arn-grant-rejected"
GROUP = "audit-report"
SERVICES = ["acm-pca", "s3"]

_ROOT_TPL = "arn:aws:acm-pca:::template/RootCACertificate/V1"


def _teardown(undo, *gone_codes):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _wait_for(read, done, what, limit_s):
    """Call ``read()`` until ``done(value)``; raise naming ``what`` when ``limit_s`` passes."""
    end = time.monotonic() + limit_s
    value = None
    while time.monotonic() < end:
        value = read()
        if done(value):
            return value
        time.sleep(2)
    raise AssertionError(f"{what} not reached in {limit_s}s; last read {value!r}")


def _until_ready(call, *codes, attempts=30):
    """Repeat ``call()`` while Private CA answers one of ``codes`` (work or a grant in flight)."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(min(2 * (attempt + 1), 5))
    raise AssertionError("unreachable: the last attempt raises")


def _refusal(call):
    """``(code, message)`` of the refused ``call()``; a success raises naming its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the audit report was expected to be refused, it returned {answer!r}")


def _keys(s3, bucket):
    return sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                  for o in page.get("Contents", []))


def _empty_and_drop_bucket(s3, bucket):
    """Delete every object the bucket holds, then the bucket; retry if a late write lands."""
    for attempt in range(6):
        keys = _keys(s3, bucket)
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _retire_ca(pca, arn):
    """Disable an active CA, delete it with the shortest window and wait for DELETED."""
    def status():
        return pca.describe_certificate_authority(
            CertificateAuthorityArn=arn)["CertificateAuthority"]["Status"]

    current = _wait_for(status, lambda s: s != "CREATING", "CA out of CREATING", 60)
    if current == "DELETED":
        return
    if current == "ACTIVE":
        pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    _wait_for(status, lambda s: s == "DELETED", "CA status DELETED", 60)


def _active_root(ctx, pca, label):
    """A root CA made ACTIVE by installing the certificate it signs for its own CSR."""
    arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": "SHA256WITHECDSA",
            "Subject": {"CommonName": ctx.unique_name(f"sim2real-{label}-")},
        },
        CertificateAuthorityType="ROOT",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_ca(pca, arn), "ResourceNotFoundException"))
    ca_shape = (rf"arn:aws[\w-]*:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/"
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert re.fullmatch(ca_shape, arn), (
        f"CreateCertificateAuthority returned an ARN not shaped {ca_shape!r}"
    )
    csr = _until_ready(lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=arn),
                       "RequestInProgressException")["Csr"]
    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=csr.encode(), SigningAlgorithm="SHA256WITHECDSA",
        TemplateArn=_ROOT_TPL, Validity={"Value": 30, "Type": "DAYS"},
    )["CertificateArn"]
    pem = _until_ready(lambda: pca.get_certificate(CertificateAuthorityArn=arn,
                                                   CertificateArn=cert_arn),
                       "RequestInProgressException")["Certificate"]
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=arn,
                                                 Certificate=pem.encode())
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket grant that names one CA in aws:SourceArn lets only that CA write its audit report:
    the same bucket refuses a second CA's report and holds no object under its CA id, while the
    named CA's report lands at its own key.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/PcaAuditReport.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-pca-srcarn-").lower()[:63].rstrip("-")
    # us-east-1 is S3's default Region, where CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    granted = _active_root(ctx, pca, "srcarn-granted")
    outsider = _active_root(ctx, pca, "srcarn-outsider")
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "acm-pca.amazonaws.com"},
            "Action": ["s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl", "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account,
                                           "aws:SourceArn": granted}},
        }],
    }))

    # Positive control first: the named CA's report is accepted once the new policy is in effect.
    ok = _until_ready(lambda: pca.create_certificate_authority_audit_report(
        CertificateAuthorityArn=granted, S3BucketName=bucket, AuditReportResponseFormat="JSON"),
        "RequestInProgressException", "ValidationException", "InvalidArgsException", attempts=10)
    granted_id = granted.rsplit("/", 1)[1]
    assert ok["S3Key"] == f"audit-report/{granted_id}/{ok['AuditReportId']}.json", (
        f"the granted CA's report key {ok['S3Key']!r} is not audit-report/<CA id>/<report id>.json"
    )
    done = _wait_for(
        lambda: pca.describe_certificate_authority_audit_report(
            CertificateAuthorityArn=granted, AuditReportId=ok["AuditReportId"]),
        lambda r: r["AuditReportStatus"] != "CREATING", "audit report out of CREATING", 600)
    assert done["AuditReportStatus"] == "SUCCESS", (
        f"the granted CA's report ended {done['AuditReportStatus']!r}, expected 'SUCCESS'"
    )
    s3.head_object(Bucket=bucket, Key=ok["S3Key"])

    got = _refusal(lambda: pca.create_certificate_authority_audit_report(
        CertificateAuthorityArn=outsider, S3BucketName=bucket, AuditReportResponseFormat="JSON"))
    want = ("ValidationException",
            "Permission error with your S3 bucket. Check that your bucket policy, encryption "
            "settings, S3 Block Public Access settings, and global account permissions are "
            "configured correctly. For more information, check the service documentation.")
    assert got == want, f"a report for the CA the grant does not name answered {got!r}, expected {want!r}"
    outsider_id = outsider.rsplit("/", 1)[1]
    stray = [k for k in _keys(s3, bucket) if outsider_id in k]
    assert stray == [], f"the refused report still wrote {stray!r} into the bucket"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
