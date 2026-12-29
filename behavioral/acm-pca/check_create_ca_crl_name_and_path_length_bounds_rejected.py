"""create-ca-crl-name-and-path-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ca-crl-name-and-path-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["acm-pca"]

_CNAME_MAX = 253
_PATH_MAX = 253
_BUCKET_MIN = 3
_BUCKET_MAX = 255
# The member path the service names in a validation message.
_WIRE_NAME = {"CustomCname": "customCname", "CustomPath": "customPath", "S3BucketName": "s3BucketName"}
# A reserved-namespace key: a request that passes model validation is refused for it, so the
# legal neighbours never create an authority.
_GUARD_TAG = {"Key": "aws:crl-length-guard", "Value": "refused"}
_GUARD_MESSAGE = (
    "Tags starting with 'aws' are categorized as AWS internal tags and cannot be used "
    "for tagging in ACM Private CA service."
)


def _retire(pca, arn: str, ctx) -> None:
    """Delete an authority a create unexpectedly made, once it has left CREATING."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30)))
    status = None
    while time.monotonic() < deadline:
        try:
            status = pca.describe_certificate_authority(
                CertificateAuthorityArn=arn)["CertificateAuthority"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status != "CREATING":
            break
        time.sleep(2)
    if status == "DELETED":
        return
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)


def _refused(ctx, pca, request: dict) -> tuple:
    """(code, message) of the refusal; an accepted create is scheduled for deletion and raises."""
    try:
        made = pca.create_certificate_authority(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    arn = made["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _retire(pca, a, ctx))
    raise AssertionError(f"the create was expected to be refused but returned an ARN of length {len(arn)}")


def _request(common_name: str, crl: dict) -> dict:
    return {
        "CertificateAuthorityConfiguration": {
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": "SHA256WITHECDSA",
            "Subject": {"CommonName": common_name},
        },
        "CertificateAuthorityType": "ROOT",
        "UsageMode": "SHORT_LIVED_CERTIFICATE",
        "RevocationConfiguration": {"CrlConfiguration": {"Enabled": False, **crl}},
        "Tags": [{"Key": "sim2real", "Value": CHECK}, _GUARD_TAG],
    }


def _subject_names(pca) -> set:
    """Every subject CommonName among the account's authorities, every page read."""
    names = set()
    for page in pca.get_paginator("list_certificate_authorities").paginate():
        for ca in page["CertificateAuthorities"]:
            name = ca.get("CertificateAuthorityConfiguration", {}).get("Subject", {}).get("CommonName")
            if name:
                names.add(name)
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CRL CustomCname and CustomPath are refused one character past 253 and S3BucketName
    outside 3..255, while each value at its bound clears length validation and is refused only
    for the reserved tag key; no refused create leaves a CA.
    """
    # Client-side checks are off so the 2-character bucket name reaches the service.
    pca = ctx.client("acm-pca", config=Config(parameter_validation=False))
    stem = ctx.unique_name("sim2real-crllen-").rstrip("-")
    member = "revocationConfiguration.crlConfiguration."

    over = [
        ("cname-over", "CustomCname", "c" * (_CNAME_MAX + 1),
         f"Member must have length less than or equal to {_CNAME_MAX}"),
        ("path-over", "CustomPath", "p" * (_PATH_MAX + 1),
         f"Member must have length less than or equal to {_PATH_MAX}"),
        ("bucket-over", "S3BucketName", "b" * (_BUCKET_MAX + 1),
         f"Member must have length less than or equal to {_BUCKET_MAX}"),
        ("bucket-under", "S3BucketName", "b" * (_BUCKET_MIN - 1),
         f"Member must have length greater than or equal to {_BUCKET_MIN}"),
    ]
    sent = []
    for label, field, value, bound in over:
        name = f"{stem}-{label}"
        sent.append(name)
        code, message = _refused(ctx, pca, _request(name, {field: value}))
        assert code == "ValidationException", (
            f"{field} of {len(value)} characters was refused with {code!r}"
        )
        assert message == (
            f"1 validation error detected: Value at '{member}{_WIRE_NAME[field]}' failed to satisfy "
            f"constraint: {bound}"
        ), f"{field} of {len(value)} characters was refused with message {message!r}"

    # Each value exactly at its bound clears the length check and meets only the reserved tag key.
    at_bound = [
        ("cname-max", "CustomCname", "c" * _CNAME_MAX),
        ("path-max", "CustomPath", "p" * _PATH_MAX),
        ("bucket-max", "S3BucketName", "b" * _BUCKET_MAX),
        ("bucket-min", "S3BucketName", "b" * _BUCKET_MIN),
    ]
    for label, field, value in at_bound:
        name = f"{stem}-{label}"
        sent.append(name)
        code, message = _refused(ctx, pca, _request(name, {field: value}))
        assert code == "InvalidTagException", (
            f"{field} of {len(value)} characters is within bounds but was refused with "
            f"{code!r}: {message!r}"
        )
        assert message == _GUARD_MESSAGE, f"{field} at its bound gave guard message {message!r}"

    present = _subject_names(pca) & set(sent)
    assert not present, f"refused creates still left authorities named {sorted(present)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
