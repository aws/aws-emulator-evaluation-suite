"""create-ca-refusals-sharing-an-idempotency-token-each-rejected-on-their-own."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ca-refusals-sharing-an-idempotency-token-each-rejected-on-their-own"
GROUP = "idempotency"
SERVICES = ["acm-pca"]

_TAG_REFUSAL = (
    "Tags starting with 'aws' are categorized as AWS internal tags and cannot be used "
    "for tagging in ACM Private CA service."
)


def _pairing_refusal(signing: str, key: str, allowed: str) -> str:
    return (f"Signing algorithm {signing} cannot be used with key type {key}. "
            f"Valid signing algorithms are: {allowed}.")


def _drop_ca(pca, arn: str) -> None:
    """Delete a CA a refused request should never have created, at the shortest window."""
    try:
        pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(ctx, pca, body: dict) -> tuple[str, str]:
    """(code, message) of the refused create; a create that succeeds is deleted, then fails."""
    try:
        made = pca.create_certificate_authority(**body)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    arn = made.get("CertificateAuthorityArn", "")
    if arn:
        ctx.on_cleanup(lambda a=arn: _drop_ca(pca, a))
    raise AssertionError("CreateCertificateAuthority accepted a request it must refuse")


def _body(cn: str, token: str, key: str, signing: str, tag_key: str) -> dict:
    return {
        "CertificateAuthorityConfiguration": {
            "KeyAlgorithm": key,
            "SigningAlgorithm": signing,
            "Subject": {"CommonName": cn, "Organization": "Example Corp"},
        },
        "CertificateAuthorityType": "ROOT",
        "UsageMode": "SHORT_LIVED_CERTIFICATE",
        "IdempotencyToken": token,
        "Tags": [{"Key": tag_key, "Value": CHECK}],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A refused CreateCertificateAuthority does not bind its IdempotencyToken: later requests with
    the same token are judged on their own body (InvalidArgsException, then InvalidTagException
    again), never answered with an earlier refusal; only the refusal envelopes are graded.
    """
    pca = ctx.client("acm-pca")
    token = ctx.unique_name("idem")[-30:]
    cn = ctx.unique_name("sim2real-pca-idem")[:60]

    first = _refusal(ctx, pca, _body(cn, token, "RSA_2048", "SHA256WITHRSA", "aws:owner"))
    assert first == ("InvalidTagException", _TAG_REFUSAL), (
        f"a reserved tag key under a fresh token drew {first!r}"
    )

    second = _refusal(ctx, pca, _body(cn, token, "EC_secp384r1", "SHA384WITHRSA", "sim2real"))
    expected_second = (
        "InvalidArgsException",
        _pairing_refusal("SHA384WITHRSA", "EC_secp384r1",
                         "SHA256WITHECDSA, SHA384WITHECDSA, SHA512WITHECDSA"),
    )
    assert second == expected_second, (
        f"an algorithm mismatch under the token a tag refusal used drew {second!r}, "
        f"expected {expected_second!r}"
    )

    third = _refusal(ctx, pca, _body(cn, token, "RSA_2048", "SHA256WITHRSA", "aws:owner"))
    assert third == ("InvalidTagException", _TAG_REFUSAL), (
        f"repeating the first body under the same token drew {third!r}, not its own tag refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
