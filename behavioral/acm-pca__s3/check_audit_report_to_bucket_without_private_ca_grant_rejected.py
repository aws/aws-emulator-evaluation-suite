"""audit-report-to-bucket-without-private-ca-grant-rejected."""
from __future__ import annotations

import csv
import io
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "audit-report-to-bucket-without-private-ca-grant-rejected"
GROUP = "audit-report"
SERVICES = ["acm-pca", "s3"]

_SELF_SIGNED = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_LABEL = "acm-pca-s3-audit-grant"


def _gone_ok(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await(read, done, what: str, budget_s: float = 180.0):
    """``read()`` until ``done(value)``; raises naming ``what`` and the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _unless_in_progress(fn):
    """``fn()``'s result, or None while AWS Private CA answers RequestInProgressException."""
    try:
        return fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RequestInProgressException":
            return None
        raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn()`` must raise; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _ca_status(pca, arn: str) -> str:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"][
        "Status"
    ]


def _retire_ca(pca, arn: str) -> None:
    """Disable the CA if it is ACTIVE, then delete it with the shortest restore window."""
    for attempt in range(10):
        try:
            status = _ca_status(pca, arn)
            if status == "DELETED":
                return
            if status == "ACTIVE":
                pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
            pca.delete_certificate_authority(
                CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7
            )
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("InvalidStateException", "ConcurrentModificationException"):
                raise
            if attempt == 9:
                raise
        time.sleep(min(2**attempt, 16))


def _drop_bucket(s3, name: str) -> None:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=name)
    keys = [obj["Key"] for page in pages for obj in page.get("Contents", [])]
    if keys:
        out = s3.delete_objects(Bucket=name, Delete={"Objects": [{"Key": k} for k in keys]})
        if out.get("Errors"):
            raise AssertionError(f"objects left in the bucket: {out['Errors'][:3]!r}")
    s3.delete_bucket(Bucket=name)


def _report_bucket(ctx, s3) -> str:
    """A tagged bucket of the check's own that AWS Private CA may write to."""
    name = ctx.unique_name("sim2real-xsvc-pcacsv-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    where = (
        {}
        if ctx.region == "us-east-1"
        else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    )
    s3.create_bucket(Bucket=name, **where)
    ctx.on_cleanup(_gone_ok(lambda n=name: _drop_bucket(s3, n), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})
    return name


def _grant_private_ca(s3, bucket: str, ca_arn: str, account: str) -> None:
    scope = {
        "StringEquals": {"aws:SourceAccount": account},
        "ArnEquals": {"aws:SourceArn": ca_arn},
    }
    principal = {"Service": "acm-pca.amazonaws.com"}
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PrivateCaPutsReports",
                "Effect": "Allow",
                "Principal": principal,
                "Action": ["s3:PutObject", "s3:PutObjectAcl"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
                "Condition": scope,
            },
            {
                "Sid": "PrivateCaReadsBucket",
                "Effect": "Allow",
                "Principal": principal,
                "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
                "Resource": f"arn:aws:s3:::{bucket}",
                "Condition": scope,
            },
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def _activated_root(ctx, pca, common_name: str) -> str:
    arn = pca.create_certificate_authority(
        CertificateAuthorityType="ROOT",
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": common_name},
        },
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _retire_ca(pca, a))
    csr = _await(
        lambda: _unless_in_progress(
            lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)["Csr"]
        ),
        bool,
        "the root CA's CSR",
    )
    self_arn = pca.issue_certificate(
        CertificateAuthorityArn=arn,
        Csr=csr.encode(),
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_SELF_SIGNED,
        Validity={"Type": "YEARS", "Value": 5},
    )["CertificateArn"]
    pem = _await(lambda: _fetch(pca, arn, self_arn), bool, "the self-signed root certificate")
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=arn, Certificate=pem.encode())
    _await(lambda: _ca_status(pca, arn), lambda s: s == "ACTIVE", "root CA status ACTIVE")
    return arn


def _fetch(pca, ca_arn: str, cert_arn: str):
    return _unless_in_progress(
        lambda: pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=cert_arn)[
            "Certificate"
        ]
    )


def _leaf_csr(common_name: str) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    request = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    )
    return request.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def _report_keys(s3, bucket: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="audit-report/")
    return sorted(obj["Key"] for page in pages for obj in page.get("Contents", []))


_CSV_COLUMNS = [
    "awsAccountId",
    "requestedByServicePrincipal",
    "certificateArn",
    "serial",
    "subject",
    "notBefore",
    "notAfter",
    "issuedAt",
    "revokedAt",
    "revocationReason",
    "templateArn",
]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An audit report naming a bucket whose policy does not admit AWS Private CA is refused and
    writes nothing; once the bucket grants it, the same call writes a CSV report listing the leaf
    at audit-report/<CA id>/<report id>.csv in that bucket.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/PcaAuditReport.html
    """
    try:
        from cryptography import x509
    except ImportError as exc:
        raise RequiredToolMissing(["cryptography"]) from exc
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")

    bucket = _report_bucket(ctx, s3)
    ca_arn = _activated_root(ctx, pca, ctx.unique_name("sim2real-pcacsv-root-"))
    found = re.fullmatch(
        rf"arn:aws[\w-]*:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/"
        r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
        ca_arn,
    )
    assert found, "the CA ARN is not a certificate-authority/<uuid> ARN"
    ca_id = found.group(1)
    leaf_name = ctx.unique_name("sim2real-pcacsv-leaf-")
    leaf_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn,
        Csr=_leaf_csr(leaf_name),
        SigningAlgorithm="SHA256WITHRSA",
        Validity={"Type": "DAYS", "Value": 30},
    )["CertificateArn"]
    leaf_pem = _await(lambda: _fetch(pca, ca_arn, leaf_arn), bool, "the issued leaf certificate")
    leaf_serial = x509.load_pem_x509_certificate(leaf_pem.encode()).serial_number

    def _ask():
        return pca.create_certificate_authority_audit_report(
            CertificateAuthorityArn=ca_arn, S3BucketName=bucket, AuditReportResponseFormat="CSV"
        )

    got = _refusal(_ask)
    assert got == (
        "ValidationException",
        "Permission error with your S3 bucket. Check that your bucket policy, encryption "
        "settings, S3 Block Public Access settings, and global account permissions are "
        "configured correctly. For more information, check the service documentation.",
    ), (
        f"an audit report into a bucket that does not admit AWS Private CA answered {got!r}"
    )
    assert _report_keys(s3, bucket) == [], "the refused report still left an object in the bucket"

    _grant_private_ca(s3, bucket, ca_arn, ctx.account)
    for attempt in range(8):
        try:
            started = _ask()
            break
        except ClientError as exc:
            # The grant just put can take seconds to reach the report writer.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
        time.sleep(min(2**attempt, 16))
    report_id, key = started["AuditReportId"], started["S3Key"]
    uuid_shape = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    assert re.fullmatch(uuid_shape, report_id), "the audit report id is not a lowercase UUID"
    assert key == f"audit-report/{ca_id}/{report_id}.csv", (
        f"the report key {key!r} is not audit-report/<CA id>/<report id>.csv"
    )

    def _state() -> str:
        state = pca.describe_certificate_authority_audit_report(
            CertificateAuthorityArn=ca_arn, AuditReportId=report_id
        )["AuditReportStatus"]
        if state == "FAILED":
            raise AssertionError(f"audit report {report_id!r} ended FAILED")
        return state

    _await(_state, lambda s: s == "SUCCESS", "audit report status SUCCESS")
    keys = _await(lambda: _report_keys(s3, bucket), lambda k: k == [key], "the report object")
    assert keys == [key], f"the bucket holds {keys!r} under audit-report/"

    text = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8")
    table = list(csv.reader(io.StringIO(text)))
    assert table and table[0] == _CSV_COLUMNS, f"the CSV header is {table[:1]!r}"
    rows = [dict(zip(table[0], line)) for line in table[1:] if line]
    mine = [r for r in rows if r["certificateArn"] == leaf_arn]
    assert len(mine) == 1, f"the CSV lists the leaf {len(mine)} times in {len(rows)} rows"
    row = mine[0]
    assert int(row["serial"].replace(":", ""), 16) == leaf_serial, (
        f"the CSV serial {row['serial']!r} is not the leaf's serial {leaf_serial:x}"
    )
    assert f"CN={leaf_name}" in row["subject"], f"the CSV subject is {row['subject']!r}"
    assert row["awsAccountId"] == ctx.account, "the CSV row names another account"
    assert row["revokedAt"] == "" and row["revocationReason"] == "", (
        f"an unrevoked leaf shows revocation fields {row['revokedAt']!r}, "
        f"{row['revocationReason']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
