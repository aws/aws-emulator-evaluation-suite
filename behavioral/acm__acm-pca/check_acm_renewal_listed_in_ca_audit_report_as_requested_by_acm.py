"""acm-renewal-listed-in-ca-audit-report-as-requested-by-acm."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acm-renewal-listed-in-ca-audit-report-as-requested-by-acm"
GROUP = "permissions"
SERVICES = ["acm", "acm-pca"]

_SELF_SIGN_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_ACM = "acm.amazonaws.com"
_RENEWAL_ACTIONS = ["GetCertificate", "IssueCertificate", "ListPermissions"]


def _wait_for(read, done, *, budget_s, what):
    """Re-read until done(value) holds; raise with the last value once budget_s is spent."""
    deadline = time.monotonic() + budget_s
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _refusal(call):
    """(code, message) of the ClientError call() raises; raises if the call is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ca_status(pca, ca_arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn)[
        "CertificateAuthority"
    ]["Status"]


def _remove_ca(pca, ca_arn):
    """Disable the CA if it is ACTIVE, then schedule its deletion with the shortest window."""

    def undo():
        deadline = time.monotonic() + 120
        sent = set()
        while True:
            try:
                status = _ca_status(pca, ca_arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if status == "DELETED":
                return
            if status == "ACTIVE" and "disable" not in sent:
                sent.add("disable")
                pca.update_certificate_authority(CertificateAuthorityArn=ca_arn, Status="DISABLED")
            elif status in ("DISABLED", "PENDING_CERTIFICATE", "EXPIRED", "FAILED") and (
                "delete" not in sent
            ):
                sent.add("delete")
                pca.delete_certificate_authority(
                    CertificateAuthorityArn=ca_arn, PermanentDeletionTimeInDays=7
                )
            if time.monotonic() > deadline:
                raise AssertionError(f"CA still {status!r} after 120s of teardown")
            time.sleep(2)

    return undo


def _drop_permission(pca, ca_arn):
    def undo():
        try:
            pca.delete_permission(CertificateAuthorityArn=ca_arn, Principal=_ACM)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _drop_certificate(acm, cert_arn):
    def undo():
        try:
            acm.delete_certificate(CertificateArn=cert_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _acm_grants(pca, ca_arn):
    pages = pca.get_paginator("list_permissions").paginate(CertificateAuthorityArn=ca_arn)
    return [p for page in pages for p in page["Permissions"] if p["Principal"] == _ACM]


def _active_root_ca(ctx, pca):
    """A self-signed ROOT CA brought to ACTIVE; returns its ARN and its certificate PEM."""
    common_name = ctx.unique_name("sim2real-xsvc-audit-")[:60]
    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": common_name},
        },
        CertificateAuthorityType="ROOT",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_remove_ca(pca, ca_arn))

    _wait_for(lambda: _ca_status(pca, ca_arn), lambda s: s == "PENDING_CERTIFICATE",
              budget_s=180, what="the new CA reaching PENDING_CERTIFICATE")
    csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn)["Csr"]
    self_cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn,
        Csr=csr.encode(),
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_SELF_SIGN_TEMPLATE,
        Validity={"Type": "YEARS", "Value": 3},
    )["CertificateArn"]

    def fetch():
        try:
            return pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=self_cert_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return {}
            raise

    pem = _wait_for(fetch, lambda r: "Certificate" in r, budget_s=120,
                    what="the self-signed CA certificate being issued")["Certificate"]
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=ca_arn, Certificate=pem.encode())
    _wait_for(lambda: _ca_status(pca, ca_arn), lambda s: s == "ACTIVE",
              budget_s=120, what="the CA reaching ACTIVE")
    return ca_arn, pem


def _report_bucket(ctx, s3):
    """A private bucket of the check's own that only this account's CA reports may write to."""
    bucket = ctx.unique_name("sim2real-xsvc-audit-")[:63].lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def empty_and_delete():
        try:
            pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
            for page in pages:
                for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(empty_and_delete)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _grant_reports(s3, bucket, account, ca_arn):
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "acm-pca.amazonaws.com"},
            "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation", "s3:PutObject", "s3:PutObjectAcl"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": account, "aws:SourceArn": ca_arn}},
        }],
    }))


def _serial_int(text):
    return int(text.replace(":", ""), 16)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The CA audit report lists the certificate ACM reissues on renewal with
    requestedByServicePrincipal acm.amazonaws.com; the first issuance of that certificate
    and the CA's own certificate carry no requester.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/PcaAuditReport.html
    """
    from cryptography import x509

    pca = ctx.client("acm-pca")
    acm = ctx.client("acm")
    s3 = ctx.client("s3")
    bucket = _report_bucket(ctx, s3)
    ca_arn, ca_pem = _active_root_ca(ctx, pca)
    ca_serial = x509.load_pem_x509_certificate(ca_pem.encode()).serial_number

    ctx.on_cleanup(_drop_permission(pca, ca_arn))
    pca.create_permission(CertificateAuthorityArn=ca_arn, Principal=_ACM, Actions=list(_RENEWAL_ACTIONS))

    domain = f"{ctx.unique_name('sim2real-xsvc-audit-').lower()}.example.com"
    cert_arn = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", CertificateAuthorityArn=ca_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(_drop_certificate(acm, cert_arn))
    issued = _wait_for(lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
                       lambda c: c["Status"] != "PENDING_VALIDATION", budget_s=240,
                       what="the private certificate leaving PENDING_VALIDATION")
    assert issued["Status"] == "ISSUED", f"the private certificate ended {issued['Status']!r}"
    # A private certificate becomes eligible for RenewCertificate once it has been exported.
    acm.export_certificate(CertificateArn=cert_arn, Passphrase=b"audit-check-passphrase")
    _wait_for(lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
              lambda c: c.get("RenewalEligibility") == "ELIGIBLE", budget_s=120,
              what="the exported certificate becoming ELIGIBLE")
    acm.renew_certificate(CertificateArn=cert_arn)
    renewed = _wait_for(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
        lambda c: c.get("RenewalSummary", {}).get("RenewalStatus") in ("SUCCESS", "FAILED"),
        budget_s=240, what="the renewal reaching a terminal status",
    )
    assert renewed["RenewalSummary"]["RenewalStatus"] == "SUCCESS", (
        f"renewal ended {renewed['RenewalSummary']!r}"
    )
    renewed_serial = _serial_int(renewed["Serial"])
    assert renewed_serial != _serial_int(issued["Serial"]), "the renewal kept the original serial"

    _grant_reports(s3, bucket, ctx.account, ca_arn)
    report = pca.create_certificate_authority_audit_report(
        CertificateAuthorityArn=ca_arn, S3BucketName=bucket, AuditReportResponseFormat="JSON"
    )
    final = _wait_for(
        lambda: pca.describe_certificate_authority_audit_report(
            CertificateAuthorityArn=ca_arn, AuditReportId=report["AuditReportId"]),
        lambda r: r["AuditReportStatus"] != "CREATING", budget_s=300,
        what="the audit report leaving CREATING",
    )
    assert final["AuditReportStatus"] == "SUCCESS", f"the audit report ended {final['AuditReportStatus']!r}"
    rows = json.loads(s3.get_object(Bucket=bucket, Key=report["S3Key"])["Body"].read())
    by_serial = {_serial_int(r["serial"]): r for r in rows}

    renewal_row = by_serial.get(renewed_serial)
    assert renewal_row is not None, (
        f"the renewed certificate's serial is missing from {len(rows)} report rows"
    )
    assert renewal_row.get("requestedByServicePrincipal") == _ACM, (
        f"the renewal row names requester {renewal_row.get('requestedByServicePrincipal')!r}"
    )
    assert renewal_row["certificateArn"].startswith(f"{ca_arn}/certificate/"), (
        "the renewal row's certificateArn is not under the issuing CA"
    )
    owner_row = by_serial.get(ca_serial)
    assert owner_row is not None, f"the CA certificate's serial is missing from {len(rows)} report rows"
    assert "requestedByServicePrincipal" not in owner_row, (
        f"the owner-issued CA certificate row names a requester: {owner_row!r}"
    )
    original_row = by_serial.get(_serial_int(issued["Serial"]))
    assert original_row is not None, "the originally issued certificate is missing from the report"
    assert "requestedByServicePrincipal" not in original_row, (
        f"the first issuance row names a requester: {original_row.get('requestedByServicePrincipal')!r}"
    )
    for row in (original_row, renewal_row):
        assert row["subject"] == f"CN={domain}", f"a row for the ACM certificate has subject {row['subject']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
