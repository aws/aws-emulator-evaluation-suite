"""audit-report-rows-omit-subject-alternative-names-of-issued-leaf."""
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

CHECK = "audit-report-rows-omit-subject-alternative-names-of-issued-leaf"
GROUP = "audit-report"
SERVICES = ["acm-pca", "s3"]

_ROOT_TPL = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_LEAF_TPL = "arn:aws:acm-pca:::template/EndEntityCertificate/V1"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# The per-certificate fields the audit report documents; nothing else may appear in a row.
_REPORT_FIELDS = {
    "awsAccountId", "requestedByServicePrincipal", "certificateArn", "serial", "subject",
    "notBefore", "notAfter", "issuedAt", "revokedAt", "revocationReason", "templateArn",
}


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


def _until_ready(call, attempts=30):
    """Repeat ``call()`` while Private CA answers RequestInProgressException."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RequestInProgressException":
                raise
            time.sleep(min(2 * (attempt + 1), 5))
    raise AssertionError(f"still RequestInProgressException after {attempts} attempts")


def _empty_and_drop_bucket(s3, bucket):
    """Delete every object the bucket holds, then the bucket; retry if a late write lands."""
    for attempt in range(6):
        keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                for o in page.get("Contents", [])]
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


def _leaf_csr(common_name, dns_name):
    """A P-256 key's PKCS#10 request carrying ``dns_name`` as its only DNS SAN."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A JSON audit report written to the CA's bucket holds one row per issued certificate; the
    leaf's row carries its serial and a subject naming its common name, the DNS SAN the leaf
    carries appears nowhere in the report, and no row holds a field beyond the documented set.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/PcaAuditReport.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-pca-audit-").lower()[:63].rstrip("-")
    # us-east-1 is S3's default Region, where CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "acm-pca.amazonaws.com"},
            "Action": ["s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl", "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))

    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-audit-root-")},
        },
        CertificateAuthorityType="ROOT",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_ca(pca, ca_arn), "ResourceNotFoundException"))
    ca_shape = (rf"arn:aws[\w-]*:acm-pca:{re.escape(ctx.region)}:{ctx.account}:"
                rf"certificate-authority/({_UUID})")
    ca_match = re.fullmatch(ca_shape, ca_arn)
    assert ca_match, f"CreateCertificateAuthority returned an ARN not shaped {ca_shape!r}"
    ca_id = ca_match.group(1)

    ca_csr = _until_ready(lambda: pca.get_certificate_authority_csr(
        CertificateAuthorityArn=ca_arn))["Csr"]
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=ca_csr.encode(), SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_ROOT_TPL, Validity={"Value": 30, "Type": "DAYS"},
    )["CertificateArn"]
    root_pem = _until_ready(lambda: pca.get_certificate(
        CertificateAuthorityArn=ca_arn, CertificateArn=root_arn))["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=root_pem.encode())

    dns_name = f"{ctx.unique_name('sim2real-san-').lower()[:50].rstrip('-')}.example.com"
    leaf_cn = ctx.unique_name("sim2real-audit-leaf-")
    leaf_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=_leaf_csr(leaf_cn, dns_name),
        SigningAlgorithm="SHA256WITHRSA", TemplateArn=_LEAF_TPL,
        Validity={"Value": 7, "Type": "DAYS"},
    )["CertificateArn"]
    cert_shape = rf"{re.escape(ca_arn)}/certificate/[0-9a-f]{{32}}"
    assert re.fullmatch(cert_shape, leaf_arn), (
        f"IssueCertificate returned a leaf ARN not shaped {cert_shape!r}"
    )
    leaf_pem = _until_ready(lambda: pca.get_certificate(
        CertificateAuthorityArn=ca_arn, CertificateArn=leaf_arn))["Certificate"]
    leaf = x509.load_pem_x509_certificate(leaf_pem.encode())
    sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert sans.get_values_for_type(x509.DNSName) == [dns_name], (
        f"the issued leaf's DNS SANs are {sans.get_values_for_type(x509.DNSName)!r}, "
        f"expected the requested [{dns_name!r}]"
    )

    report = _until_ready(lambda: pca.create_certificate_authority_audit_report(
        CertificateAuthorityArn=ca_arn, S3BucketName=bucket, AuditReportResponseFormat="JSON"))
    assert re.fullmatch(_UUID, report["AuditReportId"]), (
        f"the audit report id {report['AuditReportId']!r} is not a UUID"
    )
    want_key = f"audit-report/{ca_id}/{report['AuditReportId']}.json"
    assert report["S3Key"] == want_key, (
        f"the audit report key {report['S3Key']!r} is not audit-report/<CA id>/<report id>.json"
    )
    final = _wait_for(
        lambda: pca.describe_certificate_authority_audit_report(
            CertificateAuthorityArn=ca_arn, AuditReportId=report["AuditReportId"]),
        lambda r: r["AuditReportStatus"] != "CREATING", "audit report out of CREATING", 600)
    assert final["AuditReportStatus"] == "SUCCESS", (
        f"the audit report ended {final['AuditReportStatus']!r}, expected 'SUCCESS'"
    )

    raw = s3.get_object(Bucket=bucket, Key=report["S3Key"])["Body"].read()
    rows = json.loads(raw)
    by_arn = {r["certificateArn"]: r for r in rows}
    assert set(by_arn) == {root_arn, leaf_arn}, (
        f"the report holds {len(rows)} row(s) for {len(by_arn)} certificate(s); "
        "expected one row each for the root and the leaf this CA issued"
    )
    row = by_arn[leaf_arn]
    assert int(row["serial"].replace(":", ""), 16) == leaf.serial_number, (
        f"the leaf's row names serial {row['serial']!r}, the certificate's is {leaf.serial_number:x}"
    )
    assert leaf_cn in row["subject"], (
        f"the leaf's row subject {row['subject']!r} does not carry its common name {leaf_cn!r}"
    )
    extra = sorted({k for r in rows for k in r} - _REPORT_FIELDS)
    assert extra == [], f"report rows carry undocumented field(s) {extra!r}"
    assert dns_name.encode() not in raw, (
        f"the report bytes contain the leaf's SAN {dns_name!r}; the report must omit SANs"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
