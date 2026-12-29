"""create-ca-crl-cname-and-bucket-pattern-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ca-crl-cname-and-bucket-pattern-rejected"
GROUP = "validation"
SERVICES = ["acm-pca"]

# CnameString and S3BucketName3To255, as the service quotes them back.
_CNAME_PATTERN = "[-a-zA-Z0-9;/?:@&=+$,%_.!~*()']*"
_BUCKET_PATTERN = "[-a-zA-Z0-9._/]+"
# A reserved-namespace key: a request that passes model validation is refused for it, so the
# legal neighbours never create an authority.
_GUARD_TAG = {"Key": "aws:crl-name-guard", "Value": "refused"}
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CRL CustomCname or S3BucketName holding a character outside its pattern is refused
    naming that member, while a DNS-style name in each clears the pattern and is refused only for
    the reserved tag key; no refused create leaves a CA.
    """
    pca = ctx.client("acm-pca", config=Config(parameter_validation=False))
    stem = ctx.unique_name("sim2real-crlname-").rstrip("-")
    bucket = stem.lower()[:60]
    member = "revocationConfiguration.crlConfiguration."

    off_grammar = [
        ("cname-space", {"CustomCname": "crl example.com"}, "customCname", _CNAME_PATTERN),
        ("cname-hash", {"CustomCname": "crl.example.com#frag"}, "customCname", _CNAME_PATTERN),
        ("bucket-colon", {"S3BucketName": bucket + ":crl"}, "s3BucketName", _BUCKET_PATTERN),
        ("bucket-space", {"S3BucketName": bucket + " crl"}, "s3BucketName", _BUCKET_PATTERN),
    ]
    sent = []
    for label, crl, field, pattern in off_grammar:
        name = f"{stem}-{label}"
        sent.append(name)
        code, message = _refused(ctx, pca, _request(name, crl))
        assert code == "ValidationException", f"CRL {crl!r} was refused with {code!r}"
        assert message == (
            f"1 validation error detected: Value at '{member}{field}' failed to satisfy "
            f"constraint: Member must satisfy regular expression pattern: {pattern}"
        ), f"CRL {crl!r} refusal message was {message!r}"

    # Legal neighbours clear both patterns and are refused only for the reserved tag key.
    legal = [
        ("cname-ok", {"CustomCname": "crl.example.com"}),
        ("bucket-ok", {"S3BucketName": bucket}),
    ]
    for label, crl in legal:
        name = f"{stem}-{label}"
        sent.append(name)
        code, message = _refused(ctx, pca, _request(name, crl))
        assert code == "InvalidTagException", (
            f"CRL {crl!r} matches its pattern but the create was refused with {code!r}: {message!r}"
        )
        assert message == _GUARD_MESSAGE, f"CRL {crl!r} guard message was {message!r}"

    present = _subject_names(pca) & set(sent)
    assert not present, f"refused creates still left authorities named {sorted(present)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
