"""export-signing-certificate-verifies-under-its-ca."""
from __future__ import annotations

import base64
import datetime
import re

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "export-signing-certificate-verifies-under-its-ca"
GROUP = "key-export"
SERVICES = ["payment-cryptography"]

_EXPORT_TOKEN_DAYS = 30
_TOLERANCE = datetime.timedelta(hours=12)


def _decode(field: str) -> list[x509.Certificate]:
    """Base64-decode the field, then parse every PEM certificate inside it."""
    return x509.load_pem_x509_certificates(base64.b64decode(field, validate=True))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetParametersForExport returns a 2048-bit RSA signing certificate that its returned CA signed,
    usable for signatures, with a self-signed CA at the chain's top and an export token valid 30 days.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_GetParametersForExport.html
    """
    pc = ctx.client("payment-cryptography")
    params = pc.get_parameters_for_export(
        KeyMaterialType="TR34_KEY_BLOCK", SigningKeyAlgorithm="RSA_2048"
    )
    assert params["SigningKeyAlgorithm"] == "RSA_2048", (
        f"SigningKeyAlgorithm came back {params['SigningKeyAlgorithm']!r}"
    )
    token = params["ExportToken"]
    assert re.fullmatch(r"export-token-[0-9a-zA-Z]{16,64}", token), (
        f"ExportToken has an unexpected shape of length {len(token)}"
    )

    signing = _decode(params["SigningKeyCertificate"])
    assert len(signing) == 1, f"SigningKeyCertificate parsed into {len(signing)} certificates"
    cert = signing[0]
    key = cert.public_key()
    assert isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048, (
        f"signing key is {type(key).__name__} of {getattr(key, 'key_size', None)!r} bits"
    )
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.digital_signature is True, (
        f"the signing certificate's KeyUsage has digital_signature={usage.digital_signature!r}"
    )

    authorities = _decode(params["SigningKeyCertificateChain"])
    by_subject = {c.subject: c for c in authorities}
    assert cert.issuer in by_subject, (
        f"no chain certificate is named {cert.issuer.rfc4514_string()!r}; chain subjects are "
        f"{[c.subject.rfc4514_string() for c in authorities]!r}"
    )
    # Each link verifies against the next one up; InvalidSignature fails the check.
    current = cert
    for _ in range(len(authorities)):
        parent = by_subject.get(current.issuer)
        assert parent is not None, (
            f"the chain stops below {current.issuer.rfc4514_string()!r}"
        )
        current.verify_directly_issued_by(parent)
        if parent.subject == parent.issuer:
            break
        current = parent
    top = by_subject[current.issuer]
    assert top.subject == top.issuer, (
        f"the chain's top certificate {top.subject.rfc4514_string()!r} is not self-issued"
    )
    top.verify_directly_issued_by(top)

    until = params["ParametersValidUntilTimestamp"].astimezone(datetime.timezone.utc)
    want = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=_EXPORT_TOKEN_DAYS)
    assert abs(until - want) <= _TOLERANCE, (
        f"the export token is valid until {until.isoformat()}, expected about {want.isoformat()}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
