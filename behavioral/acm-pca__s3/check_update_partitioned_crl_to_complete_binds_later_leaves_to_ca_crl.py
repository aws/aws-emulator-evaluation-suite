"""update-partitioned-crl-to-complete-binds-later-leaves-to-ca-crl."""
from __future__ import annotations

import json
import re
import time
import uuid
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "update-partitioned-crl-to-complete-binds-later-leaves-to-ca-crl"
GROUP = "crl-publication"
SERVICES = ["acm-pca", "s3"]

# The complete CRL is written shortly after it is configured, typically within 30 minutes.
_CRL_WAIT_S = 1500.0


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _assert_ca_arn(ctx, arn: str) -> None:
    """The CA ARN names the caller's Region and account and a UUID certificate-authority id."""
    shape = rf"arn:[^:]+:acm-pca:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    assert re.fullmatch(shape + r":certificate-authority/" + _UUID, arn), (
        "CreateCertificateAuthority must return arn:<partition>:acm-pca:<Region>:<account>:"
        f"certificate-authority/<uuid>; got a {len(arn)}-character value of another shape")


def _assert_cert_arn(ca_arn: str, cert_arn: str, serial: int) -> None:
    """An issued certificate's ARN is its CA's ARN, /certificate/, then its serial in hex."""
    found = re.fullmatch(re.escape(ca_arn) + r"/certificate/([0-9a-f]+)", cert_arn)
    assert found and int(found.group(1), 16) == serial, (
        "IssueCertificate must return <CA ARN>/certificate/<serial in hex> for serial "
        f"{serial:x}; got a {len(cert_arn)}-character value of another shape")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_bucket(s3, bucket: str) -> None:
    """Delete the bucket's objects and then the bucket, with a few passes for late writes."""
    for attempt in range(6):
        pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        objs = [{"Key": o["Key"]} for page in pages for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty":
                raise
        time.sleep(min(2 ** attempt, 16))
    raise AssertionError(f"bucket {bucket!r} was not empty after 6 delete passes")


def _private_bucket(ctx, s3, label: str) -> str:
    bucket = ctx.unique_name(f"sim2real-xsvc-{label}-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    return bucket


def _admit_private_ca(ctx, s3, bucket: str) -> None:
    """A bucket policy letting this account's Private CA principal place CRLs."""
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "CrlWriter",
            "Effect": "Allow",
            "Principal": {"Service": "acm-pca.amazonaws.com"},
            "Action": ["s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl",
                       "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))


def _crl_of(bucket: str, crl_type: str, days: int = 7) -> dict:
    return {"CrlConfiguration": {
        "Enabled": True, "ExpirationInDays": days, "S3BucketName": bucket,
        "S3ObjectAcl": "BUCKET_OWNER_FULL_CONTROL", "CrlType": crl_type}}


def _retry_while_policy_settles(fn):
    """Run ``fn``; a just-written bucket policy may answer ValidationException for a moment."""
    for attempt in range(6):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
        time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def _status(pca, arn: str) -> str:
    return pca.describe_certificate_authority(
        CertificateAuthorityArn=arn)["CertificateAuthority"]["Status"]


def _wait_status(pca, arn: str, want: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        now = _status(pca, arn)
        if now == want:
            return
        if now == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"CA reads {now!r}; expected {want!r} within {budget_s:.0f} s")
        time.sleep(2)


def _retire(pca, arn: str) -> None:
    now = _status(pca, arn)
    if now == "DELETED":
        return
    if now == "CREATING":
        _wait_status(pca, arn, "PENDING_CERTIFICATE")
    if now in ("ACTIVE", "DISABLED"):
        change = {"RevocationConfiguration": {"CrlConfiguration": {"Enabled": False}}}
        if now == "ACTIVE":
            change["Status"] = "DISABLED"
        pca.update_certificate_authority(CertificateAuthorityArn=arn, **change)
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    _wait_status(pca, arn, "DELETED", budget_s=60)


def _install_root_cert(pca, arn: str) -> None:
    _wait_status(pca, arn, "PENDING_CERTIFICATE")
    partition = arn.split(":")[1]
    csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)["Csr"]
    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=csr.encode(), SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=f"arn:{partition}:acm-pca:::template/RootCACertificate/V1",
        Validity={"Value": 30, "Type": "DAYS"}, IdempotencyToken=uuid.uuid4().hex,
    )["CertificateArn"]
    deadline = time.monotonic() + 90
    while True:
        try:
            pem = pca.get_certificate(CertificateAuthorityArn=arn, CertificateArn=cert_arn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RequestInProgressException" or (
                    time.monotonic() > deadline):
                raise
        time.sleep(1)
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=pem["Certificate"].encode())
    _wait_status(pca, arn, "ACTIVE")


def _leaf(pca, ca_arn: str, host: str) -> tuple[str, x509.Certificate]:
    """(ARN, certificate) of an end-entity certificate for ``host`` issued by the CA."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
           .sign(key, hashes.SHA256()))
    partition = ca_arn.split(":")[1]
    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr.public_bytes(serialization.Encoding.PEM),
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=f"arn:{partition}:acm-pca:::template/EndEntityCertificate/V1",
        Validity={"Value": 2, "Type": "DAYS"}, IdempotencyToken=uuid.uuid4().hex,
    )["CertificateArn"]
    cert = _read_leaf(pca, ca_arn, cert_arn)
    _assert_cert_arn(ca_arn, cert_arn, cert.serial_number)
    return cert_arn, cert


def _read_leaf(pca, ca_arn: str, cert_arn: str) -> x509.Certificate:
    deadline = time.monotonic() + 90
    while True:
        try:
            pem = pca.get_certificate(CertificateAuthorityArn=ca_arn,
                                      CertificateArn=cert_arn)["Certificate"]
            return x509.load_pem_x509_certificate(pem.encode())
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RequestInProgressException" or (
                    time.monotonic() > deadline):
                raise
        time.sleep(1)


def _cdp(cert: x509.Certificate) -> list[str]:
    ext = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    return [name.value for point in ext for name in (point.full_name or [])]


def _stored_crl(pca, arn: str) -> dict:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"]["RevocationConfiguration"]["CrlConfiguration"]


def _ca_cert(pca, arn: str) -> x509.Certificate:
    pem = pca.get_certificate_authority_certificate(CertificateAuthorityArn=arn)["Certificate"]
    return x509.load_pem_x509_certificate(pem.encode())


def _published_crl(s3, bucket: str, key: str, budget_s: float):
    """The CRL at ``key`` once the service has written it; reads back off from 2 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            return x509.load_der_x509_crl(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchKey":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"nothing was published at {key!r} within {budget_s:.0f} s")
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _where(uri: str) -> tuple[str, list[str], str]:
    """A CDP URI as (scheme, its host's bucket, service and Region labels, path)."""
    parts = urlsplit(uri)
    return parts.scheme, parts.netloc.split(".")[:3], parts.path


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A partitioned-CRL CA updated to a complete CRL reads back COMPLETE; a leaf issued before
    keeps its partition CDP, a leaf issued after names crl/<CA id>.crl, and the CA-signed CRL
    the service publishes at that key in the bucket lists no revocations.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    bucket = _private_bucket(ctx, s3, "crlswap")
    _admit_private_ca(ctx, s3, bucket)

    ca_arn = _retry_while_policy_settles(lambda: pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048", "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": f"{ctx.unique_name('crlswap-')}.example.com"}},
        RevocationConfiguration=_crl_of(bucket, "PARTITIONED"), CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE", IdempotencyToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))["CertificateAuthorityArn"]
    ctx.on_cleanup(_teardown(lambda a=ca_arn: _retire(pca, a), "ResourceNotFoundException"))
    _assert_ca_arn(ctx, ca_arn)
    _install_root_cert(pca, ca_arn)
    ca_id = ca_arn.rsplit("/", 1)[1]

    early_arn, early = _leaf(pca, ca_arn, f"{ctx.unique_name('before-')}.example.com")
    early_cdp = _cdp(early)
    assert len(early_cdp) == 1, f"a partitioned leaf must carry one CDP URI, got {early_cdp!r}"
    scheme, labels, path = _where(early_cdp[0])
    segments = path.lstrip("/").split("/")
    assert (scheme, labels, len(segments), segments[:2]) == (
            "http", [bucket, "s3", ctx.region], 3, ["crl", ca_id]), (
        f"a partitioned leaf's CDP is http://<bucket host>/crl/<CA id>/<partition>.crl, "
        f"got {early_cdp!r}")

    pca.update_certificate_authority(CertificateAuthorityArn=ca_arn,
                                     RevocationConfiguration=_crl_of(bucket, "COMPLETE"))
    stored = _stored_crl(pca, ca_arn)
    assert (stored.get("CrlType"), stored["S3BucketName"]) == ("COMPLETE", bucket), (
        f"the CA must read back a COMPLETE CRL in the same bucket, got {stored!r}")

    _, late = _leaf(pca, ca_arn, f"{ctx.unique_name('after-')}.example.com")
    complete = ("http", [bucket, "s3", ctx.region], f"/crl/{ca_id}.crl")
    assert [_where(u) for u in _cdp(late)] == [complete], (
        f"a leaf issued after the switch must name the complete CRL crl/<CA id>.crl in the "
        f"bucket, got {_cdp(late)!r}")
    again = _read_leaf(pca, ca_arn, early_arn)
    assert _cdp(again) == early_cdp, (
        f"the earlier leaf must keep its partition CDP, now reads {_cdp(again)!r}")

    left = ctx.time_left()
    budget = _CRL_WAIT_S if left is None else max(5.0, min(_CRL_WAIT_S, left - 120))
    crl = _published_crl(s3, bucket, f"crl/{ca_id}.crl", budget)
    issuer = _ca_cert(pca, ca_arn)
    assert crl.issuer == issuer.subject, (
        f"the complete CRL's issuer {crl.issuer.rfc4514_string()!r} is not the CA subject")
    issuer.public_key().verify(crl.signature, crl.tbs_certlist_bytes, padding.PKCS1v15(),
                               crl.signature_hash_algorithm)
    assert len(list(crl)) == 0, f"no leaf was revoked, yet the CRL lists {len(list(crl))} entries"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
