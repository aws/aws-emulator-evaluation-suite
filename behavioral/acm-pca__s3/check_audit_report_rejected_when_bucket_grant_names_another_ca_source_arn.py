"""audit-report-rejected-when-bucket-grant-names-another-ca-source-arn."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "audit-report-rejected-when-bucket-grant-names-another-ca-source-arn"
GROUP = "audit-report"
SERVICES = ["acm-pca", "s3"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_REPORT_ID = r"[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}"
_BUCKET_REFUSAL = (
    "ValidationException",
    "Permission error with your S3 bucket. Check that your bucket policy, encryption settings, "
    "S3 Block Public Access settings, and global account permissions are configured correctly. "
    "For more information, check the service documentation.",
)


def _gone_on(undo, *missing: str):
    """Cleanup wrapper: ``undo()`` may only fail with one of the ``missing`` codes."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _until(read, ok, label: str, limit_s: float):
    """Re-read every 2 s until ``ok(value)``; raises with the last value after ``limit_s``."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: still {value!r} after {limit_s}s")
        time.sleep(2)


def _report_settled(pca, ca: str, report_id: str, limit_s: float) -> dict:
    """Poll DescribeCertificateAuthorityAuditReport until the report leaves CREATING."""
    return _until(lambda: pca.describe_certificate_authority_audit_report(
        CertificateAuthorityArn=ca, AuditReportId=report_id),
        lambda r: r["AuditReportStatus"] != "CREATING", "audit report status", limit_s)


def _report_refusal(pca, ca: str, bucket: str, limit_s: float) -> tuple[str, str]:
    """(code, message) refusing an audit report; an accepted one is waited out, then fails."""
    try:
        answer = pca.create_certificate_authority_audit_report(
            CertificateAuthorityArn=ca, S3BucketName=bucket, AuditReportResponseFormat="JSON")
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ended = _report_settled(pca, ca, answer["AuditReportId"], limit_s)
    raise AssertionError(f"the report was accepted and ended {ended['AuditReportStatus']!r}")


def _purge_bucket(s3, name: str) -> None:
    """Remove every object of the check's bucket, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=item["Key"])
    s3.delete_bucket(Bucket=name)


def _retire_ca(pca, arn: str) -> None:
    """Disable the CA when it is active, then delete it with the shortest restore window."""
    state = pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"]["Status"]
    if state == "DELETED":
        return
    if state == "ACTIVE":
        pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)


def _write_grant(partition: str, bucket: str, account: str, source_ca: str) -> str:
    """Bucket policy letting the Private CA service write reports when acting for ``source_ca``."""
    scope = {"StringEquals": {"aws:SourceAccount": account, "aws:SourceArn": source_ca}}
    principal = {"Service": "acm-pca.amazonaws.com"}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "ReportBucketRead", "Effect": "Allow", "Principal": principal,
             "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:{partition}:s3:::{bucket}", "Condition": scope},
            {"Sid": "ReportObjectWrite", "Effect": "Allow", "Principal": principal,
             "Action": ["s3:PutObject", "s3:PutObjectAcl"],
             "Resource": f"arn:{partition}:s3:::{bucket}/*", "Condition": scope},
        ],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket grant whose aws:SourceArn names a different CA refuses this CA's audit report with
    ValidationException and leaves nothing; once the condition names this CA the report lands.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/PcaAuditReport.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-pcasrc-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_gone_on(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ca = pca.create_certificate_authority(
        CertificateAuthorityType="ROOT",
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048", "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": f"{ctx.unique_name('srcroot').lower()}.example.com"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_gone_on(lambda: _retire_ca(pca, ca), "ResourceNotFoundException"))
    shape = re.fullmatch(rf"arn:(aws[a-z-]*):acm-pca:{re.escape(ctx.region)}:{ctx.account}"
                         rf":certificate-authority/{_UUID}", ca)
    assert shape, "CreateCertificateAuthority returned an ARN of another shape"
    partition = shape.group(1)
    # same account, Region and ARN form, but an authority id this run never created
    other_ca = f"{ca.rsplit('/', 1)[0]}/{uuid.uuid4()}"
    s3.put_bucket_policy(Bucket=bucket, Policy=_write_grant(partition, bucket, ctx.account, other_ca))

    pca.get_waiter("certificate_authority_csr_created").wait(
        CertificateAuthorityArn=ca, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    own_csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=ca)["Csr"].encode()
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca, Csr=own_csr, SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=f"arn:{partition}:acm-pca:::template/RootCACertificate/V1", Validity={"Type": "DAYS", "Value": 60})["CertificateArn"]
    pca.get_waiter("certificate_issued").wait(
        CertificateAuthorityArn=ca, CertificateArn=root_arn,
        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert re.fullmatch(rf"{re.escape(ca)}/certificate/[0-9a-f]{{32}}", root_arn), (
        "IssueCertificate returned a certificate ARN of another shape")
    root_pem = pca.get_certificate(CertificateAuthorityArn=ca, CertificateArn=root_arn)["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca, Certificate=root_pem.encode())
    _until(lambda: pca.describe_certificate_authority(CertificateAuthorityArn=ca)[
        "CertificateAuthority"]["Status"], lambda s: s == "ACTIVE", "CA status", 120)

    left = ctx.time_left()
    refused = _report_refusal(
        pca, ca, bucket, 600.0 if left is None else max(5.0, min(600.0, left - 90.0)))
    assert refused == _BUCKET_REFUSAL, f"the grant for another CA was answered with {refused!r}"
    left_over = s3.list_objects_v2(Bucket=bucket).get("KeyCount")
    assert left_over == 0, f"the refused report still left {left_over!r} object(s) in the bucket"

    s3.put_bucket_policy(Bucket=bucket, Policy=_write_grant(partition, bucket, ctx.account, ca))
    created = None
    for attempt in range(8):
        try:
            created = pca.create_certificate_authority_audit_report(
                CertificateAuthorityArn=ca, S3BucketName=bucket, AuditReportResponseFormat="JSON")
            break
        except ClientError as exc:
            # the replaced policy takes a few seconds to govern the service's write
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert created is not None, "CreateCertificateAuthorityAuditReport never answered"
    ca_id = ca.rsplit("/", 1)[-1]
    assert re.fullmatch(_REPORT_ID, created["AuditReportId"]), (
        "AuditReportId does not match the model's pattern")
    assert created["S3Key"] == f"audit-report/{ca_id}/{created['AuditReportId']}.json", (
        f"S3Key {created['S3Key']!r} is not audit-report/<CA id>/<report id>.json")

    left = ctx.time_left()
    cap = 600.0 if left is None else max(5.0, min(600.0, left - 90.0))
    done = _report_settled(pca, ca, created["AuditReportId"], cap)
    assert done["AuditReportStatus"] == "SUCCESS", f"the report ended {done['AuditReportStatus']!r}"
    rows = json.loads(s3.get_object(Bucket=bucket, Key=created["S3Key"])["Body"].read())
    named = sorted(r.get("certificateArn") == root_arn for r in rows)
    assert named == [True], f"{named.count(True)} of {len(rows)} row(s) name the CA's own certificate"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
