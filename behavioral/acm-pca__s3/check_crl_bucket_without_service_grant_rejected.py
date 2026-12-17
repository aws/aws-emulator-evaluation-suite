"""crl-bucket-without-service-grant-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "crl-bucket-without-service-grant-rejected"
GROUP = "crl-publication"
SERVICES = ["acm-pca", "s3"]

_PROBE_KEY = "acm-pca-permission-test-key-private"
_EXPECTED_CODE = "ValidationException"
_EXPECTED_MESSAGE = (
    "The ACM Private CA Service Principal 'acm-pca.amazonaws.com' requires "
    "'s3:GetBucketLocation' permissions for your S3 bucket. Check your S3 bucket permissions "
    "and try again."
)


def _bucket(ctx, s3) -> str:
    """A tagged, public-access-blocked bucket of this check's own."""
    name = ctx.unique_name("sim2real-xsvc-crlgrant-")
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


def _ca_request(bucket: str, common_name: str) -> dict:
    return {
        "CertificateAuthorityConfiguration": {
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": common_name, "Organization": "Example Corp"},
        },
        "RevocationConfiguration": {
            "CrlConfiguration": {
                "Enabled": True,
                "ExpirationInDays": 7,
                "S3BucketName": bucket,
                "S3ObjectAcl": "BUCKET_OWNER_FULL_CONTROL",
            }
        },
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
    raise AssertionError("CreateCertificateAuthority was accepted with a CRL bucket that grants "
                         "the service nothing")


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
    """A CRL bucket whose policy grants Private CA nothing is refused at CA creation, no CA or
    probe object appears, and the identical request succeeds once the bucket grants the service.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    common_name = f"{ctx.unique_name('crl-grant-')}.example.com"
    request = _ca_request(bucket, common_name)

    code, message = _refusal(ctx, pca, lambda: pca.create_certificate_authority(
        IdempotencyToken=uuid.uuid4().hex, **request))
    assert (code, message) == (_EXPECTED_CODE, _EXPECTED_MESSAGE), (
        f"a CRL bucket without a service grant must be refused with "
        f"{(_EXPECTED_CODE, _EXPECTED_MESSAGE)!r}, got {(code, message)!r}"
    )
    assert _cas_named(pca, common_name) == [], (
        f"the refused request left CA(s) named {common_name!r}: {_cas_named(pca, common_name)!r}"
    )
    assert _keys(s3, bucket) == [], f"the refused request wrote into the bucket: {_keys(s3, bucket)!r}"

    _grant(ctx, s3, bucket)
    arn = None
    for attempt in range(6):
        try:
            arn = pca.create_certificate_authority(
                IdempotencyToken=uuid.uuid4().hex, **request)["CertificateAuthorityArn"]
            break
        except ClientError as exc:
            # A fresh bucket policy can take a moment to be honoured by the service.
            if exc.response["Error"]["Code"] != _EXPECTED_CODE or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(lambda a=arn: _retire_ca(pca, a))

    crl = pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"]["RevocationConfiguration"]["CrlConfiguration"]
    assert (crl["Enabled"], crl["S3BucketName"], crl["ExpirationInDays"]) == (True, bucket, 7), (
        f"the accepted CA must read back the CRL bucket it was given, got {crl!r}"
    )
    assert _keys(s3, bucket) == [_PROBE_KEY], (
        f"after the grant the bucket must hold only the service's write probe "
        f"{_PROBE_KEY!r}, got {_keys(s3, bucket)!r}"
    )
    listed = _cas_named(pca, common_name)
    assert len(listed) == 1, (
        f"the accepted request must list exactly one CA named {common_name!r}, got {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
