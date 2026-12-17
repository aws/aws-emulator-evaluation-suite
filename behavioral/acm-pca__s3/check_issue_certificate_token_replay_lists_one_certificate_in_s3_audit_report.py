"""issue-certificate-token-replay-lists-one-certificate-in-s3-audit-report."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "issue-certificate-token-replay-lists-one-certificate-in-s3-audit-report"
GROUP = "issuance"
SERVICES = ["acm-pca", "s3"]

_SELF_SIGNED = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_LABEL = "acm-pca-s3-idempotent-issue"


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
    name = ctx.unique_name("sim2real-xsvc-pcaidm-").lower()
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
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """IssueCertificate returns an ARN under its CA ending in the new certificate's serial; a replay
    with the same idempotency token returns that ARN, and the S3 audit report lists exactly the
    certificates the first call and a call with a fresh token issued.
    """
    try:
        from cryptography import x509
    except ImportError as exc:
        raise RequiredToolMissing(["cryptography"]) from exc
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")

    bucket = _report_bucket(ctx, s3)
    ca_arn = _activated_root(ctx, pca, ctx.unique_name("sim2real-pcaidm-root-"))
    _grant_private_ca(s3, bucket, ca_arn, ctx.account)

    leaf_name = ctx.unique_name("sim2real-pcaidm-leaf-")
    csr = _leaf_csr(leaf_name)

    def _issue(token: str) -> str:
        return pca.issue_certificate(
            CertificateAuthorityArn=ca_arn,
            Csr=csr,
            SigningAlgorithm="SHA256WITHRSA",
            Validity={"Type": "DAYS", "Value": 30},
            IdempotencyToken=token,
        )["CertificateArn"]

    first_token, second_token = ctx.unique_name("tok-a-"), ctx.unique_name("tok-b-")
    first = _issue(first_token)
    replay = _issue(first_token)
    fresh = _issue(second_token)
    assert replay == first, "a replay with the same idempotency token returned another ARN"
    assert fresh != first, "a fresh idempotency token returned the first certificate's ARN"

    for arn in (first, fresh):
        owner, _, cert_id = arn.rpartition("/certificate/")
        assert owner == ca_arn, "an issued certificate's ARN is not under the issuing CA"
        pem = _await(lambda a=arn: _fetch(pca, ca_arn, a), bool, "an issued certificate")
        serial = x509.load_pem_x509_certificate(pem.encode()).serial_number
        assert int(cert_id, 16) == serial, (
            f"the ARN's certificate id {cert_id!r} is not the certificate's serial {serial:x}"
        )

    _, rows = _json_audit_rows(pca, s3, ca_arn, bucket)
    ours = sorted(r["certificateArn"] for r in rows if f"CN={leaf_name}" in r.get("subject", ""))
    assert ours == sorted([first, fresh]), (
        f"the audit report lists {len(ours)} certificate(s) for the leaf subject, expected the "
        f"2 the distinct tokens issued; matches first={ours.count(first)}, fresh={ours.count(fresh)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
