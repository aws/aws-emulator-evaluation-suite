"""audit-report-from-disabled-ca-lists-certificate-issued-while-active."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "audit-report-from-disabled-ca-lists-certificate-issued-while-active"
GROUP = "audit-report"
SERVICES = ["acm-pca", "s3"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_REPORT_ID = r"[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}"


def _gone_on(undo, *missing: str):
    """Cleanup wrapper: ``undo()`` may only fail with one of the ``missing`` codes."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _refusal_of(call) -> tuple[str, str]:
    """(Error.Code, Error.Message) that ``call`` is refused with; a success is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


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


def _sign(pca, ca: str, csr: bytes, template: str, days: int) -> tuple[str, str]:
    """IssueCertificate and wait until it is retrievable; returns (ARN, PEM)."""
    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca, Csr=csr, SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=template, Validity={"Type": "DAYS", "Value": days},
    )["CertificateArn"]
    pca.get_waiter("certificate_issued").wait(
        CertificateAuthorityArn=ca, CertificateArn=cert_arn,
        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    pem = pca.get_certificate(CertificateAuthorityArn=ca, CertificateArn=cert_arn)["Certificate"]
    return cert_arn, pem


def _leaf_csr(common_name: str) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    request = x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, hashes.SHA256())
    return request.public_bytes(serialization.Encoding.PEM)


def _write_grant(partition: str, bucket: str, account: str, ca: str) -> str:
    """Bucket policy letting the Private CA service, on behalf of this CA only, write reports."""
    scope = {"StringEquals": {"aws:SourceAccount": account, "aws:SourceArn": ca}}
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


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A DISABLED CA refuses IssueCertificate with InvalidStateException yet still writes an audit
    report to the bucket named on input, and that report lists the certificate issued while active.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/PcaUpdateStatus.html
    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/PcaAuditReport.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-pcadis-").lower()
    leaf_cn = f"{ctx.unique_name('leaf').lower()}.example.com"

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
            "Subject": {"CommonName": f"{ctx.unique_name('disroot').lower()}.example.com"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_gone_on(lambda: _retire_ca(pca, ca), "ResourceNotFoundException"))
    shape = re.fullmatch(rf"arn:(aws[a-z-]*):acm-pca:{re.escape(ctx.region)}:{ctx.account}"
                         rf":certificate-authority/{_UUID}", ca)
    assert shape, "CreateCertificateAuthority returned an ARN of another shape"
    partition = shape.group(1)
    leaf_template = f"arn:{partition}:acm-pca:::template/EndEntityCertificate/V1"
    s3.put_bucket_policy(Bucket=bucket, Policy=_write_grant(partition, bucket, ctx.account, ca))
    pca.get_waiter("certificate_authority_csr_created").wait(
        CertificateAuthorityArn=ca, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    own_csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=ca)["Csr"].encode()
    _, root_pem = _sign(
        pca, ca, own_csr, f"arn:{partition}:acm-pca:::template/RootCACertificate/V1", 60)
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca, Certificate=root_pem.encode())
    _until(lambda: pca.describe_certificate_authority(CertificateAuthorityArn=ca)[
        "CertificateAuthority"]["Status"], lambda s: s == "ACTIVE", "CA status", 120)

    leaf_arn, _ = _sign(pca, ca, _leaf_csr(leaf_cn), leaf_template, 3)
    assert re.fullmatch(rf"{re.escape(ca)}/certificate/[0-9a-f]{{32}}", leaf_arn), (
        "IssueCertificate returned a certificate ARN of another shape")

    pca.update_certificate_authority(CertificateAuthorityArn=ca, Status="DISABLED")
    status = _until(lambda: pca.describe_certificate_authority(CertificateAuthorityArn=ca)[
        "CertificateAuthority"]["Status"], lambda s: s == "DISABLED", "CA status", 60)
    assert status == "DISABLED", f"the CA reads {status!r} after UpdateCertificateAuthority"

    refused = _refusal_of(lambda: pca.issue_certificate(
        CertificateAuthorityArn=ca, Csr=_leaf_csr(f"late.{leaf_cn}"),
        SigningAlgorithm="SHA256WITHRSA", TemplateArn=leaf_template,
        Validity={"Type": "DAYS", "Value": 3}))
    assert refused == ("InvalidStateException",
                       "The certificate authority is not in a valid state for issuing certificates"), (
        f"IssueCertificate on the disabled CA answered {refused!r}")

    created = None
    for attempt in range(8):
        try:
            created = pca.create_certificate_authority_audit_report(
                CertificateAuthorityArn=ca, S3BucketName=bucket, AuditReportResponseFormat="JSON")
            break
        except ClientError as exc:
            # a new bucket policy can take a few seconds before the service's write passes
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert created is not None, "CreateCertificateAuthorityAuditReport never answered"
    ca_id = ca.rsplit("/", 1)[-1]
    report_id = created["AuditReportId"]
    assert re.fullmatch(_REPORT_ID, report_id), "AuditReportId does not match the model's pattern"
    assert created["S3Key"] == f"audit-report/{ca_id}/{report_id}.json", (
        f"S3Key {created['S3Key']!r} is not audit-report/<CA id>/<report id>.json")

    left = ctx.time_left()
    cap = 600.0 if left is None else max(5.0, min(600.0, left - 90.0))
    done = _until(lambda: pca.describe_certificate_authority_audit_report(
        CertificateAuthorityArn=ca, AuditReportId=report_id),
        lambda r: r["AuditReportStatus"] != "CREATING", "audit report status", cap)
    assert done["AuditReportStatus"] == "SUCCESS", (
        f"the report from the disabled CA ended {done['AuditReportStatus']!r}")
    assert (done["S3BucketName"], done["S3Key"]) == (bucket, created["S3Key"]), (
        f"the report is described at {done['S3BucketName']!r} / {done['S3Key']!r}")

    rows = json.loads(s3.get_object(Bucket=bucket, Key=created["S3Key"])["Body"].read())
    mine = [r for r in rows if r.get("certificateArn") == leaf_arn]
    assert len(mine) == 1, f"{len(mine)} row(s) of {len(rows)} name the certificate issued while active"
    late = [r for r in rows if f"CN=late.{leaf_cn}" in r.get("subject", "").split(",")]
    assert not late, f"{len(late)} row(s) list the subject IssueCertificate refused on the disabled CA"
    assert len(rows) == 2, f"the report lists {len(rows)} row(s), not the root and the one leaf"
    row = mine[0]
    assert row["serial"].replace(":", "") == leaf_arn.rsplit("/", 1)[-1], (
        f"row serial {row['serial']!r} does not spell the serial in the certificate ARN")
    assert f"CN={leaf_cn}" in row["subject"].split(","), f"row subject is {row['subject']!r}"
    assert row["templateArn"] == leaf_template, f"row templateArn is {row['templateArn']!r}"
    assert "revokedAt" not in row, f"the unrevoked certificate's row carries revokedAt {row!r}"
    assert row["awsAccountId"] == ctx.account, "the row names another account than the CA owner's"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
