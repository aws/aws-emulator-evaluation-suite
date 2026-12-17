"""crl-default-public-read-acl-on-blocked-bucket-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "crl-default-public-read-acl-on-blocked-bucket-rejected"
GROUP = "crl-publication"
SERVICES = ["acm-pca", "s3"]

_PROBE_KEY = "acm-pca-permission-test-key-private"
_EXPECTED_CODE = "ValidationException"
_EXPECTED_MESSAGE = (
    "Permission error with your S3 bucket. Check that your bucket policy, encryption settings, "
    "S3 Block Public Access settings, and global account permissions are configured correctly. "
    "For more information, check the service documentation."
)
_UNGRANTED_CODE = "ValidationException"


def _bucket(ctx, s3) -> str:
    """A tagged, public-access-blocked bucket of this check's own."""
    name = ctx.unique_name("sim2real-xsvc-crlacl-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(
        Bucket=name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    return name


def _drop_bucket(s3, name: str) -> None:
    """Empty and delete ``name``; an object written during the delete earns another round."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=name, Delete={"Objects": keys})
            s3.delete_bucket(Bucket=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty":
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"bucket {name} still held objects after 6 empty-and-delete rounds")


def _grant(ctx, s3, bucket: str) -> None:
    """Let the Private CA service principal of this account write into ``bucket``."""
    scoped = {"StringEquals": {"aws:SourceAccount": ctx.account}}
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "acm-pca.amazonaws.com"},
                "Action": ["s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl",
                           "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                "Condition": scoped,
            }
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def _retire_ca(pca, arn: str) -> None:
    """Delete the CA with the shortest restore window and wait until it reads DELETED."""
    deadline = time.monotonic() + 50
    deleted = False
    while time.monotonic() < deadline:
        try:
            status = pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
                "CertificateAuthority"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if status == "CREATING":
            time.sleep(2)
            continue
        if status == "ACTIVE":
            pca.update_certificate_authority(
                CertificateAuthorityArn=arn, Status="DISABLED",
                RevocationConfiguration={"CrlConfiguration": {"Enabled": False}},
            )
        if not deleted:
            pca.delete_certificate_authority(CertificateAuthorityArn=arn,
                                             PermanentDeletionTimeInDays=7)
            deleted = True
        time.sleep(1)
    raise AssertionError(f"certificate authority {arn} did not reach DELETED within 50 s")


def _ca_request(bucket: str, common_name: str, acl: str | None) -> dict:
    crl = {"Enabled": True, "ExpirationInDays": 7, "S3BucketName": bucket}
    if acl is not None:
        crl["S3ObjectAcl"] = acl
    return {
        "CertificateAuthorityConfiguration": {
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": common_name, "Organization": "Example Corp"},
        },
        "RevocationConfiguration": {"CrlConfiguration": crl},
        "CertificateAuthorityType": "ROOT",
        "UsageMode": "SHORT_LIVED_CERTIFICATE",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


def _refusal(ctx, pca, fn) -> tuple[str, str]:
    """(code, message) of the refused create; an accepted create is retired, then raises."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    arn = made["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _retire_ca(pca, a))
    raise AssertionError("CreateCertificateAuthority was accepted with a public-read or omitted CRL "
                         "ACL on a bucket that blocks public ACLs")


def _cas_named(pca, common_name: str) -> list[str]:
    found = []
    for page in pca.get_paginator("list_certificate_authorities").paginate():
        for ca in page["CertificateAuthorities"]:
            subject = ca.get("CertificateAuthorityConfiguration", {}).get("Subject", {})
            if subject.get("CommonName") == common_name:
                found.append(ca["Status"])
    return found


def _keys(s3, bucket: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return [o["Key"] for page in pages for o in page.get("Contents", [])]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """On a public-access-blocked bucket an omitted S3ObjectAcl is refused at CA creation exactly as
    an explicit PUBLIC_READ is, while BUCKET_OWNER_FULL_CONTROL on the same bucket is accepted.

    Reference: https://docs.aws.amazon.com/privateca/latest/APIReference/API_CrlConfiguration.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    _grant(ctx, s3, bucket)
    common_name = f"{ctx.unique_name('crl-acl-')}.example.com"
    control_name = f"{ctx.unique_name('crl-acl-ok-')}.example.com"

    arn = None
    for attempt in range(6):
        try:
            arn = pca.create_certificate_authority(
                IdempotencyToken=uuid.uuid4().hex,
                **_ca_request(bucket, control_name, "BUCKET_OWNER_FULL_CONTROL"),
            )["CertificateAuthorityArn"]
            break
        except ClientError as exc:
            # A fresh bucket policy can take a moment to be honoured by the service.
            if exc.response["Error"]["Code"] != _UNGRANTED_CODE or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(lambda a=arn: _retire_ca(pca, a))
    crl = pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"]["RevocationConfiguration"]["CrlConfiguration"]
    assert (crl["S3BucketName"], crl["S3ObjectAcl"]) == (bucket, "BUCKET_OWNER_FULL_CONTROL"), (
        f"the accepted CA must read back its bucket and private ACL, got {crl!r}"
    )
    assert _keys(s3, bucket) == [_PROBE_KEY], (
        f"the accepted CA must leave only the private write probe {_PROBE_KEY!r}, "
        f"got {_keys(s3, bucket)!r}"
    )

    code, message = _refusal(ctx, pca, lambda: pca.create_certificate_authority(
        IdempotencyToken=uuid.uuid4().hex, **_ca_request(bucket, common_name, "PUBLIC_READ")))
    assert (code, message) == (_EXPECTED_CODE, _EXPECTED_MESSAGE), (
        f"an explicit PUBLIC_READ CRL ACL on a blocked bucket must be refused with "
        f"{(_EXPECTED_CODE, _EXPECTED_MESSAGE)!r}, got {(code, message)!r}"
    )
    code, message = _refusal(ctx, pca, lambda: pca.create_certificate_authority(
        IdempotencyToken=uuid.uuid4().hex, **_ca_request(bucket, common_name, None)))
    assert (code, message) == (_EXPECTED_CODE, _EXPECTED_MESSAGE), (
        f"an omitted CRL ACL on a blocked bucket must be refused like PUBLIC_READ with "
        f"{(_EXPECTED_CODE, _EXPECTED_MESSAGE)!r}, got {(code, message)!r}"
    )
    controls = _cas_named(pca, control_name)
    assert len(controls) == 1, (
        f"the accepted request must list exactly one CA named {control_name!r}, got {controls!r}"
    )
    assert _cas_named(pca, common_name) == [], (
        f"the refused requests left CA(s) named {common_name!r}: {_cas_named(pca, common_name)!r}"
    )
    assert _keys(s3, bucket) == [_PROBE_KEY], (
        f"the refused requests must add no object beside the private probe, "
        f"got {_keys(s3, bucket)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
