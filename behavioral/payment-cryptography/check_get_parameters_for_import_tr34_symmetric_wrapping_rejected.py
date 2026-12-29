"""get-parameters-for-import-tr34-symmetric-wrapping-rejected."""
from __future__ import annotations

import base64
import re

from behavioral_harness import tags
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

CHECK = "get-parameters-for-import-tr34-symmetric-wrapping-rejected"
GROUP = "import-parameters"
SERVICES = ["payment-cryptography"]


def _certificate(encoded: str) -> x509.Certificate:
    """A certificate the service returns as base64 of its PEM text."""
    return x509.load_pem_x509_certificate(base64.b64decode(encoded))


def _tr34_parameters(pc, algorithm: str) -> dict:
    return pc.get_parameters_for_import(KeyMaterialType="TR34_KEY_BLOCK",
                                        WrappingKeyAlgorithm=algorithm)


def _assert_rsa_wrapping(params: dict, algorithm: str, bits: int) -> None:
    """Assert a TR-34 wrapping certificate of ``bits`` RSA bits issued by the returned chain."""
    assert params["WrappingKeyAlgorithm"] == algorithm, (
        f"the TR-34 parameters name wrapping algorithm {params['WrappingKeyAlgorithm']!r}, "
        f"expected {algorithm!r}"
    )
    token = params["ImportToken"]
    assert re.fullmatch(r"import-token-[0-9a-zA-Z]{16,64}", token), (
        f"the import token has shape {token[:13]!r}... of {len(token)} characters"
    )
    leaf = _certificate(params["WrappingKeyCertificate"])
    root = _certificate(params["WrappingKeyCertificateChain"])
    leaf.verify_directly_issued_by(root)
    public = leaf.public_key()
    assert isinstance(public, rsa.RSAPublicKey) and public.key_size == bits, (
        f"the wrapping certificate holds {type(public).__name__} of "
        f"{getattr(public, 'key_size', None)!r} bits, expected RSA {bits}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """GetParametersForImport for a TR-34 key block refuses a symmetric AES_128 wrapping key with
    ValidationException; RSA_3072 yields a token and a 3072-bit certificate issued by the chain.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_GetParametersForImport.html
    """
    pc = ctx.client("payment-cryptography")

    _assert_rsa_wrapping(_tr34_parameters(pc, "RSA_3072"), "RSA_3072", 3072)

    try:
        result = _tr34_parameters(pc, "AES_128")
    except ClientError as exc:
        error = exc.response["Error"]
    else:
        raise AssertionError(f"TR-34 parameters for AES_128 were issued: {sorted(result)!r}")
    expected = "WrappingKeyAlgorithm AES_128 is not valid for GetParametersForImport."
    assert (error.get("Code"), error.get("Message")) == ("ValidationException", expected), (
        f"an AES_128 TR-34 request gave {error!r}, expected ValidationException {expected!r}"
    )

    _assert_rsa_wrapping(_tr34_parameters(pc, "RSA_3072"), "RSA_3072", 3072)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
