"""get-certificate-arn-length-edge."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-certificate-arn-length-edge"
GROUP = "error-semantics"
SERVICES = ["acm-pca"]

_ARN_MAX = 200
_TOO_LONG = (
    "1 validation error detected: Value at '{member}' failed to satisfy constraint: "
    "Member must have length less than or equal to 200"
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _padded(prefix: str, length: int) -> str:
    """``prefix`` followed by lowercase hex digits up to exactly ``length`` characters."""
    digits = ""
    while len(prefix) + len(digits) < length:
        digits += uuid.uuid4().hex
    value = prefix + digits[: length - len(prefix)]
    assert len(value) == length, f"built a value of {len(value)} characters, wanted {length}"
    return value


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetCertificate refuses a CA ARN or certificate ARN of 201 characters as too long, while
    an ARN of exactly 200 characters passes validation and is refused only by the lookup.

    Reference: https://docs.aws.amazon.com/privateca/latest/APIReference/API_GetCertificate.html
    """
    pca = ctx.client("acm-pca")
    ca_prefix = f"arn:aws:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/"
    ca_arn = ca_prefix + str(uuid.uuid4())
    cert_prefix = f"{ca_arn}/certificate/"

    long_ca = _padded(ca_prefix, _ARN_MAX + 1)
    code, msg = _refusal(
        lambda: pca.get_certificate(
            CertificateAuthorityArn=long_ca, CertificateArn=f"{ca_arn}/certificate/0a1b2c3d"
        )
    )
    assert code == "ValidationException", f"a 201-character CA ARN was refused with {code!r}"
    expected = _TOO_LONG.format(member="certificateAuthorityArn")
    assert msg == expected, f"a 201-character CA ARN gave message {msg!r}, expected {expected!r}"

    max_ca = _padded(ca_prefix, _ARN_MAX)
    code, msg = _refusal(
        lambda: pca.get_certificate(
            CertificateAuthorityArn=max_ca, CertificateArn=f"{ca_arn}/certificate/0a1b2c3d"
        )
    )
    assert code == "ResourceNotFoundException", (
        f"a 200-character CA ARN naming no CA was refused with {code!r}, not as a missing CA"
    )
    assert msg == "Could not find specified CA", f"a missing 200-character CA ARN gave {msg!r}"

    long_cert = _padded(cert_prefix, _ARN_MAX + 1)
    code, msg = _refusal(
        lambda: pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=long_cert)
    )
    assert code == "ValidationException", (
        f"a 201-character certificate ARN was refused with {code!r}"
    )
    expected = _TOO_LONG.format(member="certificateArn")
    assert msg == expected, (
        f"a 201-character certificate ARN gave message {msg!r}, expected {expected!r}"
    )

    max_cert = _padded(cert_prefix, _ARN_MAX)
    code, msg = _refusal(
        lambda: pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=max_cert)
    )
    assert code == "ResourceNotFoundException", (
        f"a 200-character certificate ARN under a missing CA was refused with {code!r}"
    )
    assert msg == "Could not find specified CA", (
        f"a 200-character certificate ARN under a missing CA gave {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
