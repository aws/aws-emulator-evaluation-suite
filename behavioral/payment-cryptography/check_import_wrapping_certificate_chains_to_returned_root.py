"""import-wrapping-certificate-chains-to-returned-root."""
from __future__ import annotations

import base64
import datetime
import re

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "import-wrapping-certificate-chains-to-returned-root"
GROUP = "key-import"
SERVICES = ["payment-cryptography"]

_TOKEN_VALIDITY = datetime.timedelta(days=30)
_SLACK = datetime.timedelta(hours=12)


def _pem_certs(field: str) -> list[x509.Certificate]:
    """The certificates in a base64-wrapped PEM field, as the API reference describes it."""
    pem = base64.b64decode(field, validate=True)
    return x509.load_pem_x509_certificates(pem)


def _issued_wrapping_cert(resp: dict, algorithm: str, bits: int) -> x509.Certificate:
    """Check one response: echo, token form, leaf key size and the leaf's signature by the chain."""
    assert resp["WrappingKeyAlgorithm"] == algorithm, (
        f"WrappingKeyAlgorithm echoed {resp['WrappingKeyAlgorithm']!r}, expected {algorithm!r}"
    )
    token = resp["ImportToken"]
    assert re.fullmatch(r"import-token-[0-9a-zA-Z]{16,64}", token), (
        f"ImportToken has an unexpected shape of length {len(token)}"
    )
    leaves = _pem_certs(resp["WrappingKeyCertificate"])
    assert len(leaves) == 1, f"WrappingKeyCertificate held {len(leaves)} certificates, expected 1"
    leaf = leaves[0]
    chain = _pem_certs(resp["WrappingKeyCertificateChain"])
    assert chain, "WrappingKeyCertificateChain held no certificate"

    public = leaf.public_key()
    assert isinstance(public, rsa.RSAPublicKey), (
        f"wrapping key is {type(public).__name__}, expected an RSA public key"
    )
    assert public.key_size == bits, f"wrapping key is {public.key_size} bits, expected {bits}"

    issuers = [c for c in chain if c.subject == leaf.issuer]
    assert len(issuers) == 1, (
        f"{len(issuers)} chain certificates carry the leaf's issuer name {leaf.issuer.rfc4514_string()!r}"
    )
    issuer = issuers[0]
    # Raises InvalidSignature when the chain certificate did not sign the leaf.
    leaf.verify_directly_issued_by(issuer)
    constraints = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert constraints.ca is True, f"the signing chain certificate has CA={constraints.ca!r}"

    valid_until = resp["ParametersValidUntilTimestamp"].astimezone(datetime.timezone.utc)
    expected = datetime.datetime.now(datetime.timezone.utc) + _TOKEN_VALIDITY
    assert abs(valid_until - expected) <= _SLACK, (
        f"ParametersValidUntilTimestamp is {valid_until.isoformat()}, expected about "
        f"{expected.isoformat()} (30 days from now)"
    )
    assert leaf.not_valid_after_utc >= valid_until - _SLACK, (
        f"wrapping certificate expires {leaf.not_valid_after_utc.isoformat()}, before the token "
        f"it is issued with ({valid_until.isoformat()})"
    )
    return leaf


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetParametersForImport returns an RSA wrapping certificate of the requested size, signed by a CA
    in the returned chain, with a token valid 30 days; each material type gets its own token and cert.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_GetParametersForImport.html
    """
    pc = ctx.client("payment-cryptography")

    cryptogram = pc.get_parameters_for_import(
        KeyMaterialType="KEY_CRYPTOGRAM", WrappingKeyAlgorithm="RSA_3072"
    )
    leaf_3072 = _issued_wrapping_cert(cryptogram, "RSA_3072", 3072)

    tr34 = pc.get_parameters_for_import(
        KeyMaterialType="TR34_KEY_BLOCK", WrappingKeyAlgorithm="RSA_2048"
    )
    leaf_2048 = _issued_wrapping_cert(tr34, "RSA_2048", 2048)

    assert tr34["ImportToken"] != cryptogram["ImportToken"], (
        "imports of two material types were issued the same ImportToken"
    )
    assert leaf_2048.serial_number != leaf_3072.serial_number, (
        "the two wrapping certificates carry the same serial number"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
