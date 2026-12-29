"""create-ca-reserved-tag-outranks-algorithm-mismatch-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ca-reserved-tag-outranks-algorithm-mismatch-rejected"
GROUP = "precedence"
SERVICES = ["acm-pca"]

_RESERVED_TAG = (
    "Tags starting with 'aws' are categorized as AWS internal tags and cannot be used "
    "for tagging in ACM Private CA service."
)
_RSA_FAMILY = ("SHA256WITHRSA, SHA384WITHRSA, SHA512WITHRSA, "
               "SHA256WITHRSA_PSS, SHA384WITHRSA_PSS, SHA512WITHRSA_PSS")


def _mismatch(signing: str, key: str) -> str:
    return (f"Signing algorithm {signing} cannot be used with key type {key}. "
            f"Valid signing algorithms are: {_RSA_FAMILY}.")


def _remove_ca(pca, arn: str) -> None:
    try:
        pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused(ctx, pca, request: dict) -> tuple[str, str]:
    """The (code, message) AWS refuses ``request`` with; an accepted create is removed and fails."""
    try:
        out = pca.create_certificate_authority(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    arn = out.get("CertificateAuthorityArn", "")
    if arn:
        ctx.on_cleanup(lambda a=arn: _remove_ca(pca, a))
    raise AssertionError("a CreateCertificateAuthority that must be refused was accepted")


def _request(cn: str, signing: str, tag_key: str) -> dict:
    return {
        "CertificateAuthorityConfiguration": {
            "KeyAlgorithm": "RSA_4096",
            "SigningAlgorithm": signing,
            "Subject": {"CommonName": cn, "Country": "US"},
        },
        "CertificateAuthorityType": "SUBORDINATE",
        "UsageMode": "SHORT_LIVED_CERTIFICATE",
        "Tags": [{"Key": tag_key, "Value": "precedence"}],
    }


@tags("axis:precedence", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A create whose signing algorithm mismatches its RSA key and whose tag key is reserved is
    refused with InvalidTagException for the tag; the InvalidArgsException the mismatch alone
    draws loses; only the refusal envelopes are graded.
    """
    pca = ctx.client("acm-pca")
    cn = ctx.unique_name("sim2real-pca-prec")[:60]

    tag_only = _refused(ctx, pca, _request(cn, "SHA512WITHRSA", "aws:team"))
    assert tag_only == ("InvalidTagException", _RESERVED_TAG), (
        f"a reserved tag key on an otherwise valid create drew {tag_only!r}"
    )

    mismatch_only = _refused(ctx, pca, _request(cn, "SHA256WITHECDSA", "sim2real"))
    expected = ("InvalidArgsException", _mismatch("SHA256WITHECDSA", "RSA_4096"))
    assert mismatch_only == expected, (
        f"an ECDSA signing algorithm on an RSA_4096 key drew {mismatch_only!r}, expected {expected!r}"
    )

    both = _refused(ctx, pca, _request(cn, "SHA256WITHECDSA", "aws:team"))
    assert both == ("InvalidTagException", _RESERVED_TAG), (
        f"with both the mismatch and the reserved tag key, the refusal was {both!r}, "
        "expected the reserved tag refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
