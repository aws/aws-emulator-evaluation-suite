"""subordinate-ca-signed-from-its-csr-listed-in-root-s3-audit-report."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "subordinate-ca-signed-from-its-csr-listed-in-root-s3-audit-report"
GROUP = "ca-hierarchy"
SERVICES = ["acm-pca", "s3"]

_SELF_SIGNED = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_SUBORDINATE = "arn:aws:acm-pca:::template/SubordinateCACertificate_PathLen0/V1"
_LABEL = "acm-pca-s3-subordinate"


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
    name = ctx.unique_name("sim2real-xsvc-pcasub-").lower()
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


def _json_audit_rows(pca, s3, ca_arn: str, bucket: str) -> tuple[str, list]:
    """Write a JSON audit report into ``bucket``; return its key and the rows S3 serves."""
    for attempt in range(8):
        try:
            started = pca.create_certificate_authority_audit_report(
                CertificateAuthorityArn=ca_arn,
                S3BucketName=bucket,
                AuditReportResponseFormat="JSON",
            )
            break
        except ClientError as exc:
            # A bucket policy put moments ago can take seconds to reach the report writer; until
            # then the call fails RequestFailedException or ValidationException "Permission error".
            err = exc.response["Error"]
            propagating = err["Code"] == "RequestFailedException" or (
                err["Code"] == "ValidationException"
                and err.get("Message", "").startswith("Permission error with your S3 bucket")
            )
            if not propagating or attempt == 7:
                raise
        time.sleep(min(2**attempt, 16))
    report_id, key = started["AuditReportId"], started["S3Key"]

    def _state() -> str:
        state = pca.describe_certificate_authority_audit_report(
            CertificateAuthorityArn=ca_arn, AuditReportId=report_id
        )["AuditReportStatus"]
        if state == "FAILED":
            raise AssertionError(f"audit report {report_id!r} ended FAILED")
        return state

    _await(_state, lambda s: s == "SUCCESS", "audit report status SUCCESS")
    return key, _s3_rows(s3, bucket, key)


def _s3_rows(s3, bucket: str, key: str) -> list:
    return json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A subordinate CA's own CSR, signed by the root with the path-length-0 subordinate template,
    activates the subordinate, and the root's audit report in S3 lists that CA certificate with the
    subordinate's subject, serial and template.
    """
    try:
        from cryptography import x509
    except ImportError as exc:
        raise RequiredToolMissing(["cryptography"]) from exc
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")

    bucket = _report_bucket(ctx, s3)
    root_arn = _activated_root(ctx, pca, ctx.unique_name("sim2real-pcasub-root-"))
    _grant_private_ca(s3, bucket, root_arn, ctx.account)

    sub_name = ctx.unique_name("sim2real-pcasub-mid-")
    sub_arn = pca.create_certificate_authority(
        CertificateAuthorityType="SUBORDINATE",
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": sub_name},
        },
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=sub_arn: _retire_ca(pca, a))
    csr_pem = _await(
        lambda: _unless_in_progress(
            lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=sub_arn)["Csr"]
        ),
        bool,
        "the subordinate CA's CSR",
    )
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    csr_cn = csr.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    assert csr_cn == sub_name, f"the subordinate's CSR names {csr_cn!r}, not its own subject"

    sub_cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=root_arn,
        Csr=csr_pem.encode(),
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_SUBORDINATE,
        Validity={"Type": "YEARS", "Value": 2},
    )["CertificateArn"]
    assert sub_cert_arn.startswith(f"{root_arn}/certificate/"), (
        "the subordinate certificate's ARN is not under the issuing root CA"
    )
    sub_pem = _await(lambda: _fetch(pca, root_arn, sub_cert_arn), bool, "the subordinate cert")
    root_pem = pca.get_certificate_authority_certificate(CertificateAuthorityArn=root_arn)[
        "Certificate"
    ]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=sub_arn,
        Certificate=sub_pem.encode(),
        CertificateChain=root_pem.encode(),
    )
    _await(lambda: _ca_status(pca, sub_arn), lambda s: s == "ACTIVE", "subordinate status ACTIVE")
    installed = pca.get_certificate_authority_certificate(CertificateAuthorityArn=sub_arn)
    assert installed["Certificate"].strip() == sub_pem.strip(), (
        "the subordinate CA serves a certificate other than the one the root issued from its CSR"
    )

    cert = x509.load_pem_x509_certificate(sub_pem.encode())
    assert cert.public_key().public_numbers() == csr.public_key().public_numbers(), (
        "the issued subordinate certificate does not carry the CSR's public key"
    )
    limits = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert (limits.ca, limits.path_length) == (True, 0), (
        f"basic constraints are ca={limits.ca!r} pathlen={limits.path_length!r}, expected True, 0"
    )

    _, rows = _json_audit_rows(pca, s3, root_arn, bucket)
    mine = [r for r in rows if r.get("certificateArn") == sub_cert_arn]
    assert len(mine) == 1, f"the root's report lists the subordinate {len(mine)} times: {rows!r}"
    row = mine[0]
    assert row.get("templateArn") == _SUBORDINATE, f"the row's template is {row.get('templateArn')!r}"
    assert f"CN={sub_name}" in row.get("subject", ""), f"the row's subject is {row.get('subject')!r}"
    assert int(row["serial"].replace(":", ""), 16) == cert.serial_number, (
        f"the row's serial {row['serial']!r} is not the subordinate certificate's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
