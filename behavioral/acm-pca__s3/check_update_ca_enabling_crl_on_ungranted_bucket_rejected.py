"""update-ca-enabling-crl-on-ungranted-bucket-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-ca-enabling-crl-on-ungranted-bucket-rejected"
GROUP = "crl-bucket"
SERVICES = ["acm-pca", "s3"]

# Private CA writes this object to prove it may write CRLs with a BUCKET_OWNER_FULL_CONTROL ACL.
_PROBE_OBJECT = "acm-pca-permission-test-key-private"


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


def _refusal(call):
    """``(code, message)`` of the refused ``call()``; a success raises naming its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused, it returned {answer!r}")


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


def _crl_of(pca, arn):
    ca = pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"]
    return ca.get("RevocationConfiguration", {}).get("CrlConfiguration", {})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Turning CRLs on for an existing CA is refused while the bucket grants Private CA nothing:
    the CA keeps CRLs off and the bucket gets no probe object, and once the bucket grants the
    service the identical update succeeds and Private CA writes its probe object there.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-pca-crlupd-").lower()[:63].rstrip("-")
    # us-east-1 is S3's default Region, where CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": "SHA256WITHECDSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-crlupd-root-")},
        },
        CertificateAuthorityType="ROOT",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_ca(pca, ca_arn), "ResourceNotFoundException"))
    ca_shape = (rf"arn:aws[\w-]*:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/"
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert re.fullmatch(ca_shape, ca_arn), (
        f"CreateCertificateAuthority returned an ARN not shaped {ca_shape!r}"
    )
    _wait_for(lambda: pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn)[
        "CertificateAuthority"]["Status"], lambda s: s == "PENDING_CERTIFICATE",
        "CA status PENDING_CERTIFICATE", 120)
    assert _crl_of(pca, ca_arn).get("Enabled") is False, (
        f"a CA created without revocation reports CRL configuration {_crl_of(pca, ca_arn)!r}"
    )

    crl = {"Enabled": True, "ExpirationInDays": 7, "S3BucketName": bucket,
           "S3ObjectAcl": "BUCKET_OWNER_FULL_CONTROL"}

    def update():
        return pca.update_certificate_authority(
            CertificateAuthorityArn=ca_arn, RevocationConfiguration={"CrlConfiguration": crl})

    got = _refusal(update)
    want = ("ValidationException",
            "The ACM Private CA Service Principal 'acm-pca.amazonaws.com' requires "
            "'s3:GetBucketLocation' permissions for your S3 bucket. Check your S3 bucket "
            "permissions and try again.")
    assert got == want, (
        f"enabling CRLs on a bucket with no grant answered {got!r}, expected {want!r}"
    )
    assert _crl_of(pca, ca_arn).get("Enabled") is False, (
        f"after the refused update the CA reports CRL configuration {_crl_of(pca, ca_arn)!r}"
    )
    assert _keys(s3, bucket) == [], f"the refused update left objects {_keys(s3, bucket)!r}"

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
    # A new bucket policy reaches the service principal after a short delay.
    for attempt in range(8):
        try:
            update()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))

    now = _wait_for(lambda: _crl_of(pca, ca_arn), lambda c: c.get("Enabled") is True,
                    "CRL configuration enabled", 60)
    assert (now.get("S3BucketName"), now.get("S3ObjectAcl")) == (bucket, "BUCKET_OWNER_FULL_CONTROL"), (
        f"the granted update reads back bucket/ACL {(now.get('S3BucketName'), now.get('S3ObjectAcl'))!r}"
    )
    keys = _wait_for(lambda: _keys(s3, bucket), lambda k: _PROBE_OBJECT in k,
                     "probe object in the CRL bucket", 120)
    assert _PROBE_OBJECT in keys, f"the granted bucket holds {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
