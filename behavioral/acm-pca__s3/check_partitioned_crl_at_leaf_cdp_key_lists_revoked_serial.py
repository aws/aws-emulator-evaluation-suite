"""partitioned-crl-at-leaf-cdp-key-lists-revoked-serial."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "partitioned-crl-at-leaf-cdp-key-lists-revoked-serial"
GROUP = "crl-bucket"
SERVICES = ["acm-pca", "s3"]

_ROOT_TPL = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_LEAF_TPL = "arn:aws:acm-pca:::template/EndEntityCertificate/V1"
# Private CA publishes a revocation to the CRL asynchronously, documented as about 30 minutes.
_CRL_WAIT_S = 1700.0
# Leaves issued while looking for two that share a CRL partition.
_MAX_LEAVES = 28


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


def _budget_s(ctx, cap_s):
    """``cap_s`` bounded by the run's remaining time, keeping a margin for teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 120.0))


def _wait_for(read, done, what, limit_s, pause_s=2.0):
    """Call ``read()`` until ``done(value)``; raise naming ``what`` when ``limit_s`` passes."""
    end = time.monotonic() + limit_s
    value = None
    while time.monotonic() < end:
        value = read()
        if done(value):
            return value
        time.sleep(pause_s)
    raise AssertionError(f"{what} not reached in {limit_s:.0f}s; last read {value!r}")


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


def _leaf_csr(common_name):
    key = ec.generate_private_key(ec.SECP256R1())
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
            .sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM))


def _cdp_uri(cert):
    """The single full-name URI of the certificate's CRL distribution point."""
    points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    uris = [n.value for p in points for n in (p.full_name or [])
            if isinstance(n, x509.UniformResourceIdentifier)]
    assert len(uris) == 1, f"the leaf's CDP holds {len(uris)} URI(s): {uris!r}"
    return uris[0]


def _key_in_bucket(uri, bucket):
    """The object key a CDP URI names, for a virtual-hosted or path-style bucket address."""
    path = urlparse(uri).path.lstrip("/")
    return path[len(bucket) + 1:] if path.startswith(f"{bucket}/") else path


def _fetch_crl(s3, bucket, key):
    try:
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchKey":
            return None
        raise
    return x509.load_der_x509_crl(body)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With partitioned CRLs, the CRL Private CA writes to the bucket key a leaf's CDP names is
    CA-signed, carries a critical IDP naming that same URI, and after RevokeCertificate lists the
    revoked serial with its reason while an unrevoked leaf in the same partition stays off it.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-pca-part-").lower()[:63].rstrip("-")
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

    revocation = {"CrlConfiguration": {
        "Enabled": True, "ExpirationInDays": 7, "S3BucketName": bucket,
        "S3ObjectAcl": "BUCKET_OWNER_FULL_CONTROL", "CrlType": "PARTITIONED"}}
    ca_arn = _until_ready(lambda: pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": "SHA256WITHECDSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-part-root-")},
        },
        RevocationConfiguration=revocation,
        CertificateAuthorityType="ROOT",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ), "ValidationException", attempts=8)["CertificateAuthorityArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_ca(pca, ca_arn), "ResourceNotFoundException"))
    ca_shape = (rf"arn:aws[\w-]*:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/"
                r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")
    ca_match = re.fullmatch(ca_shape, ca_arn)
    assert ca_match, f"CreateCertificateAuthority returned an ARN not shaped {ca_shape!r}"
    ca_id = ca_match.group(1)
    crl_cfg = pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn)[
        "CertificateAuthority"]["RevocationConfiguration"]["CrlConfiguration"]
    assert (crl_cfg.get("CrlType"), crl_cfg.get("S3BucketName")) == ("PARTITIONED", bucket), (
        f"the CA reads back CRL type/bucket {(crl_cfg.get('CrlType'), crl_cfg.get('S3BucketName'))!r}"
    )

    ca_csr = _until_ready(lambda: pca.get_certificate_authority_csr(
        CertificateAuthorityArn=ca_arn), "RequestInProgressException")["Csr"]
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=ca_csr.encode(), SigningAlgorithm="SHA256WITHECDSA",
        TemplateArn=_ROOT_TPL, Validity={"Value": 30, "Type": "DAYS"})["CertificateArn"]
    root_pem = _until_ready(lambda: pca.get_certificate(
        CertificateAuthorityArn=ca_arn, CertificateArn=root_arn),
        "RequestInProgressException")["Certificate"]
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=ca_arn,
                                                 Certificate=root_pem.encode())
    root = x509.load_pem_x509_certificate(root_pem.encode())

    # Private CA spreads leaves over partitions, so issue until two leaves name the same CDP URI.
    by_uri = {}
    leaves = {}
    for _ in range(_MAX_LEAVES):
        arn = pca.issue_certificate(
            CertificateAuthorityArn=ca_arn, Csr=_leaf_csr(ctx.unique_name("sim2real-part-leaf-")),
            SigningAlgorithm="SHA256WITHECDSA", TemplateArn=_LEAF_TPL,
            Validity={"Value": 7, "Type": "DAYS"})["CertificateArn"]
        pem = _until_ready(lambda a=arn: pca.get_certificate(
            CertificateAuthorityArn=ca_arn, CertificateArn=a),
            "RequestInProgressException")["Certificate"]
        leaf = x509.load_pem_x509_certificate(pem.encode())
        leaf_uri = _cdp_uri(leaf)
        if leaf_uri in by_uri:
            leaves = {"revoked": by_uri[leaf_uri], "kept": leaf}
            break
        by_uri[leaf_uri] = leaf
    assert leaves, f"{_MAX_LEAVES} leaves of one CA named {len(by_uri)} distinct CRL partitions"

    uri = _cdp_uri(leaves["revoked"])
    key = _key_in_bucket(uri, bucket)
    assert key.endswith(".crl") and key != f"crl/{ca_id}.crl", (
        f"a partitioned CA's leaf names CRL key {key!r}, not a partition of its own"
    )

    revoked_serial = leaves["revoked"].serial_number
    pca.revoke_certificate(CertificateAuthorityArn=ca_arn, CertificateSerial=f"{revoked_serial:x}",
                           RevocationReason="KEY_COMPROMISE")

    def listed():
        crl = _fetch_crl(s3, bucket, key)
        if crl is None or crl.get_revoked_certificate_by_serial_number(revoked_serial) is None:
            return None
        return crl

    # poll-interval: a CRL is republished minutes after a revocation, so reads are spaced 15 s.
    crl = _wait_for(listed, lambda c: c is not None, f"revoked serial on the CRL at {key!r}",
                    _budget_s(ctx, _CRL_WAIT_S), pause_s=15.0)

    assert crl.is_signature_valid(root.public_key()), "the partition CRL does not verify with the CA key"
    assert crl.issuer == root.subject, (
        f"the partition CRL issuer {crl.issuer.rfc4514_string()!r} is not the CA subject"
    )
    idp = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint)
    idp_uris = [n.value for n in (idp.value.full_name or [])]
    assert (idp.critical, idp_uris) == (True, [uri]), (
        f"the partition CRL's IDP is critical={idp.critical!r} naming {idp_uris!r}; "
        f"expected a critical IDP naming the leaf's CDP {uri!r}"
    )
    entry = crl.get_revoked_certificate_by_serial_number(revoked_serial)
    reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
    assert reason == x509.ReasonFlags.key_compromise, f"the CRL entry's reason is {reason!r}"
    assert crl.get_revoked_certificate_by_serial_number(leaves["kept"].serial_number) is None, (
        "the unrevoked leaf's serial is listed on the partition CRL"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
