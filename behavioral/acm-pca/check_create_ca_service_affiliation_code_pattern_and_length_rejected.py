"""create-ca-service-affiliation-code-pattern-and-length-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ca-service-affiliation-code-pattern-and-length-rejected"
GROUP = "create-validation"
SERVICES = ["acm-pca"]

# Every request below also names a CA type outside the enum, so validation refuses each one and
# no CA is ever created; what differs between requests is whether the code is listed beside it.
_TYPE_ERROR = (
    "Value at 'certificateAuthorityType' failed to satisfy constraint: "
    "Member must satisfy enum value set: [ROOT, SUBORDINATE]"
)
_CODE_FIELD = "serviceAffiliation.serviceAffiliationCode"


def _retire(pca, arn):
    """Delete a CA that should never have been created."""
    try:
        pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_refusal(ctx, pca, common_name, code):
    """(code, message) of the refused create; an accepted one is deleted, then raises."""
    try:
        made = pca.create_certificate_authority(
            CertificateAuthorityConfiguration={
                "KeyAlgorithm": "RSA_2048",
                "SigningAlgorithm": "SHA256WITHRSA",
                "Subject": {"CommonName": common_name},
            },
            CertificateAuthorityType="INTERMEDIATE",
            UsageMode="SERVICE_AFFILIATED",
            ServiceAffiliation={"ServiceAffiliationCode": code},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    arn = made["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _retire(pca, a))
    raise AssertionError(f"a CA create with an off-enum type was accepted: {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ServiceAffiliationCode is held to ^[A-Z][A-Z0-9_]*$ and 128 characters: a lower-case or
    129-character code is a second validation error, while 'ACM' and a 128-character code are not.
    """
    pca = ctx.client("acm-pca")
    common_name = ctx.unique_name("sim2real-affiliated")

    upper = _create_refusal(ctx, pca, common_name, "ACM")
    assert upper == ("ValidationException", f"1 validation error detected: {_TYPE_ERROR}"), (
        f"a code matching the pattern must not be reported, got {upper!r}"
    )
    lower = _create_refusal(ctx, pca, common_name, "acm")
    assert lower == (
        "ValidationException",
        f"2 validation errors detected: {_TYPE_ERROR}; Value at '{_CODE_FIELD}' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [A-Z][A-Z0-9_]*",
    ), f"a lower-case code gave {lower!r}"

    at_limit = _create_refusal(ctx, pca, common_name, "A" + "B" * 127)
    assert at_limit == ("ValidationException", f"1 validation error detected: {_TYPE_ERROR}"), (
        f"a 128-character code must not be reported, got {at_limit!r}"
    )
    past_limit = _create_refusal(ctx, pca, common_name, "A" + "B" * 128)
    assert past_limit == (
        "ValidationException",
        f"2 validation errors detected: {_TYPE_ERROR}; Value at '{_CODE_FIELD}' failed to satisfy "
        "constraint: Member must have length less than or equal to 128",
    ), f"a 129-character code gave {past_limit!r}"

    # Independent read: no CA in the Region carries the subject the refused creates named.
    named = [
        ca["CertificateAuthorityArn"]
        for page in pca.get_paginator("list_certificate_authorities").paginate()
        for ca in page["CertificateAuthorities"]
        if ca.get("CertificateAuthorityConfiguration", {}).get("Subject", {}).get("CommonName")
        == common_name
    ]
    assert named == [], f"{len(named)} CA(s) exist with the refused creates' subject"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
