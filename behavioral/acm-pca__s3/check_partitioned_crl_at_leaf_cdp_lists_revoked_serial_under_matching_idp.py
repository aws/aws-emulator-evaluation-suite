"""partitioned-crl-at-leaf-cdp-lists-revoked-serial-under-matching-idp."""
from __future__ import annotations

import datetime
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

CHECK = "partitioned-crl-at-leaf-cdp-lists-revoked-serial-under-matching-idp"
GROUP = "crl-publication"
SERVICES = ["acm-pca", "s3"]

# A partition's CRL is regenerated after a revocation, typically within 30 minutes.
_CRL_WAIT_S = 1500.0
_CRL_DAYS = 3
_PARTITION_FILE = re.compile(r"[A-Za-z0-9_-]+\.crl")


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


def _empty_then_remove(s3, bucket: str) -> None:
    """Delete every object, then the bucket; a CRL written meanwhile earns one more pass."""
    for attempt in range(6):
        listing = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        doomed = [{"Key": item["Key"]} for page in listing for item in page.get("Contents", [])]
        for start in range(0, len(doomed), 1000):
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed[start:start + 1000]})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty":
                raise
        time.sleep(min(2 ** attempt, 16))
    raise AssertionError(f"bucket {bucket!r} kept receiving objects through 6 delete passes")


def _crl_bucket(ctx, s3) -> str:
    """A private bucket that admits this account's Private CA service principal."""
    bucket = ctx.unique_name("sim2real-xsvc-pcrl-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_then_remove(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    statement = {
        "Sid": "PrivateCaWritesCrls",
        "Effect": "Allow",
        "Principal": {"Service": "acm-pca.amazonaws.com"},
        "Action": ["s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl", "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}))
    return bucket


def _ca_status(pca, arn: str) -> str:
    return pca.describe_certificate_authority(
        CertificateAuthorityArn=arn)["CertificateAuthority"]["Status"]


def _await_ca(pca, arn: str, want: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        seen = _ca_status(pca, arn)
        if seen == want:
            return
        if seen == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"CA status is {seen!r}, waited {budget_s:.0f} s for {want!r}")
        time.sleep(2)


def _decommission(pca, arn: str) -> None:
    """Stop CRL publication, disable, delete with the shortest window and wait for DELETED."""
    status = _ca_status(pca, arn)
    if status == "DELETED":
        return
    if status == "CREATING":
        _await_ca(pca, arn, "PENDING_CERTIFICATE")
    if status in ("ACTIVE", "DISABLED"):
        change = {"RevocationConfiguration": {"CrlConfiguration": {"Enabled": False}}}
        if status == "ACTIVE":
            change["Status"] = "DISABLED"
        pca.update_certificate_authority(CertificateAuthorityArn=arn, **change)
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    _await_ca(pca, arn, "DELETED", budget_s=60)


def _fetch_cert(pca, ca_arn: str, cert_arn: str) -> dict:
    deadline = time.monotonic() + 90
    while True:
        try:
            return pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=cert_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RequestInProgressException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"certificate was still being issued after 90 s: {exc}")
        time.sleep(1)


def _template(ca_arn: str, name: str) -> str:
    partition = ca_arn.split(":")[1]
    return f"arn:{partition}:acm-pca:::template/{name}/V1"


def _self_sign(pca, ca_arn: str) -> x509.Certificate:
    """Sign the root's own CSR with itself and install it, leaving the CA ACTIVE."""
    _await_ca(pca, ca_arn, "PENDING_CERTIFICATE")
    csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn)["Csr"]
    issued = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr.encode(), SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_template(ca_arn, "RootCACertificate"),
        Validity={"Value": 30, "Type": "DAYS"}, IdempotencyToken=uuid.uuid4().hex)
    pem = _fetch_cert(pca, ca_arn, issued["CertificateArn"])["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=pem.encode())
    _await_ca(pca, ca_arn, "ACTIVE")
    cert = x509.load_pem_x509_certificate(pem.encode())
    _assert_cert_arn(ca_arn, issued["CertificateArn"], cert.serial_number)
    return cert


def _issue_leaf(pca, ca_arn: str, host: str) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
           .sign(key, hashes.SHA256()))
    issued = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr.public_bytes(serialization.Encoding.PEM),
        SigningAlgorithm="SHA256WITHRSA", TemplateArn=_template(ca_arn, "EndEntityCertificate"),
        Validity={"Value": 2, "Type": "DAYS"}, IdempotencyToken=uuid.uuid4().hex)
    pem = _fetch_cert(pca, ca_arn, issued["CertificateArn"])["Certificate"]
    cert = x509.load_pem_x509_certificate(pem.encode())
    _assert_cert_arn(ca_arn, issued["CertificateArn"], cert.serial_number)
    return cert


def _cdp_uris(cert: x509.Certificate) -> list[str]:
    points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    return [name.value for point in points for name in (point.full_name or [])]


def _colon_hex(serial: int) -> str:
    digits = f"{serial:x}"
    digits = digits.rjust(len(digits) + len(digits) % 2, "0")
    return ":".join(digits[i:i + 2] for i in range(0, len(digits), 2))


def _await_crl_listing(s3, bucket: str, key: str, serial: int, budget_s: float):
    """The CRL at ``key`` once it lists ``serial``; polls back off from 2 s."""
    deadline = time.monotonic() + budget_s
    pause, last = 2.0, "no object yet"
    while True:
        try:
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchKey":
                raise
        else:
            crl = x509.load_der_x509_crl(body)
            if crl.get_revoked_certificate_by_serial_number(serial) is not None:
                return crl
            last = f"a CRL listing {len(list(crl))} other serial(s)"
        if time.monotonic() > deadline:
            raise AssertionError(f"{key!r} did not list the revoked serial within "
                                 f"{budget_s:.0f} s; last saw {last}")
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _await_crl(s3, bucket: str, key: str, budget_s: float):
    """The CRL at ``key`` once the service has written it; polls back off from 2 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            return x509.load_der_x509_crl(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchKey":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"no CRL appeared at {key!r} within {budget_s:.0f} s")
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A partitioned-CRL CA binds each leaf to a crl/<CA id>/<partition>.crl key; once a leaf is
    revoked the CA-signed CRL there lists it with its reason under a critical IDP naming that CDP
    and spans about ExpirationInDays, while an unrevoked sibling's own partition CRL omits it.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html
    Reference: https://docs.aws.amazon.com/privateca/latest/APIReference/API_CrlConfiguration.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    bucket = _crl_bucket(ctx, s3)
    subject = f"{ctx.unique_name('pcrl-root-')}.example.com"
    crl_config = {
        "Enabled": True, "ExpirationInDays": _CRL_DAYS, "S3BucketName": bucket,
        "S3ObjectAcl": "BUCKET_OWNER_FULL_CONTROL", "CrlType": "PARTITIONED",
    }
    ca_arn = None
    for attempt in range(6):
        try:
            ca_arn = pca.create_certificate_authority(
                CertificateAuthorityConfiguration={
                    "KeyAlgorithm": "RSA_2048", "SigningAlgorithm": "SHA256WITHRSA",
                    "Subject": {"CommonName": subject, "Organization": "Example Corp"}},
                RevocationConfiguration={"CrlConfiguration": crl_config},
                CertificateAuthorityType="ROOT", UsageMode="SHORT_LIVED_CERTIFICATE",
                IdempotencyToken=uuid.uuid4().hex,
                Tags=[{"Key": "sim2real", "Value": CHECK}])["CertificateAuthorityArn"]
            break
        except ClientError as exc:
            # The bucket policy written just before can take a moment to reach the service.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(_teardown(lambda a=ca_arn: _decommission(pca, a), "ResourceNotFoundException"))
    _assert_ca_arn(ctx, ca_arn)
    ca_id = ca_arn.rsplit("/", 1)[1]

    stored = pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn)[
        "CertificateAuthority"]["RevocationConfiguration"]["CrlConfiguration"]
    assert (stored.get("CrlType"), stored.get("S3BucketName")) == ("PARTITIONED", bucket), (
        f"the CA must read back a PARTITIONED CRL in its bucket, got {stored!r}")

    ca_cert = _self_sign(pca, ca_arn)
    kept = _issue_leaf(pca, ca_arn, f"{ctx.unique_name('kept-')}.example.com")
    revoked = _issue_leaf(pca, ca_arn, f"{ctx.unique_name('gone-')}.example.com")

    uris = _cdp_uris(revoked)
    assert len(uris) == 1, f"the leaf must carry one CDP URI, got {uris!r}"
    cdp = urlsplit(uris[0])
    assert (cdp.scheme, cdp.netloc.split(".")[:3]) == ("http", [bucket, "s3", ctx.region]), (
        f"the CDP must name the CRL bucket's regional S3 host over http, got {uris[0]!r}")
    segments = cdp.path.lstrip("/").split("/")
    assert len(segments) == 3 and segments[:2] == ["crl", ca_id], (
        f"a partitioned CDP path is crl/<CA id>/<partition>.crl, got {cdp.path!r}")
    assert _PARTITION_FILE.fullmatch(segments[2]), (
        f"the partition file must be <partition id>.crl, got {segments[2]!r}")
    sibling_uris = _cdp_uris(kept)
    assert len(sibling_uris) == 1, f"the sibling leaf must carry one CDP URI, got {sibling_uris!r}"
    sibling = urlsplit(sibling_uris[0])
    sibling_segments = sibling.path.lstrip("/").split("/")
    assert (sibling.netloc, len(sibling_segments), sibling_segments[:2]) == (
        cdp.netloc, 3, ["crl", ca_id]) and _PARTITION_FILE.fullmatch(sibling_segments[2]), (
        f"the sibling's CDP must be a partition of the same CA, got {sibling_uris[0]!r}")

    pca.revoke_certificate(CertificateAuthorityArn=ca_arn,
                           CertificateSerial=_colon_hex(revoked.serial_number),
                           RevocationReason="KEY_COMPROMISE")

    left = ctx.time_left()
    budget = _CRL_WAIT_S if left is None else max(5.0, min(_CRL_WAIT_S, left - 150))
    crl = _await_crl_listing(s3, bucket, cdp.path.lstrip("/"), revoked.serial_number, budget)

    idp = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint)
    named = [n.value for n in (idp.value.full_name or [])]
    assert (idp.critical, named) == (True, uris), (
        f"the partition CRL's IDP must be critical and name the leaf's CDP {uris!r}, got "
        f"critical={idp.critical!r} names={named!r}")
    assert crl.issuer == ca_cert.subject, (
        f"CRL issuer {crl.issuer.rfc4514_string()!r} is not the CA subject "
        f"{ca_cert.subject.rfc4514_string()!r}")
    ca_cert.public_key().verify(crl.signature, crl.tbs_certlist_bytes, padding.PKCS1v15(),
                                crl.signature_hash_algorithm)
    entry = crl.get_revoked_certificate_by_serial_number(revoked.serial_number)
    reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
    assert reason == x509.ReasonFlags.key_compromise, (
        f"the revoked entry must carry keyCompromise, got {reason!r}")
    assert crl.get_revoked_certificate_by_serial_number(kept.serial_number) is None, (
        "the revoked leaf's partition CRL lists the sibling leaf that was never revoked")

    left = ctx.time_left()
    budget = _CRL_WAIT_S if left is None else max(5.0, min(_CRL_WAIT_S, left - 120))
    own = _await_crl(s3, bucket, sibling.path.lstrip("/"), budget)
    own_idp = own.extensions.get_extension_for_class(x509.IssuingDistributionPoint)
    own_named = [n.value for n in (own_idp.value.full_name or [])]
    assert (own_idp.critical, own_named) == (True, sibling_uris), (
        f"the sibling's partition CRL must carry a critical IDP naming {sibling_uris!r}, got "
        f"critical={own_idp.critical!r} names={own_named!r}")
    assert own.get_revoked_certificate_by_serial_number(kept.serial_number) is None, (
        "the sibling's own partition CRL lists it although it was never revoked")
    span = crl.next_update_utc - crl.last_update_utc
    floor = datetime.timedelta(days=_CRL_DAYS)
    # A partition CRL's thisUpdate can sit up to an hour before the ExpirationInDays window starts.
    assert floor <= span <= floor + datetime.timedelta(hours=1), (
        f"nextUpdate - thisUpdate must be ExpirationInDays={_CRL_DAYS} days, up to one hour "
        f"more, got {span!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
