"""get-parameters-for-import-symmetric-wrapping-algorithm-rejected."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "get-parameters-for-import-symmetric-wrapping-algorithm-rejected"
GROUP = "import-parameters"
SERVICES = ["payment-cryptography"]


def _refusal(call):
    """``(code, message)`` of a refused call; an accepted call raises with its result."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _certificate(encoded: str) -> x509.Certificate:
    """A wrapping or chain certificate, delivered as base64 of its PEM text."""
    return x509.load_pem_x509_certificate(base64.b64decode(encoded))


def _wrapping_key_bits(params: dict) -> int:
    """RSA modulus size of the wrapping certificate, after checking it chains to the returned CA."""
    leaf = _certificate(params["WrappingKeyCertificate"])
    issuer = _certificate(params["WrappingKeyCertificateChain"])
    leaf.verify_directly_issued_by(issuer)
    public = leaf.public_key()
    assert isinstance(public, rsa.RSAPublicKey), f"the wrapping key is {type(public).__name__}, not RSA"
    return public.key_size


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Key-cryptogram import parameters carry a CA-signed RSA wrapping certificate of the requested
    size, and a symmetric WrappingKeyAlgorithm (AES_256) is refused with a ValidationException.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_GetParametersForImport.html
    """
    pc = ctx.client("payment-cryptography")

    sizes = {}
    tokens = set()
    for algorithm, bits in (("RSA_2048", 2048), ("RSA_3072", 3072)):
        params = pc.get_parameters_for_import(KeyMaterialType="KEY_CRYPTOGRAM", WrappingKeyAlgorithm=algorithm)
        token = params["ImportToken"]
        assert re.fullmatch(r"import-token-[0-9a-zA-Z]{16,64}", token), (
            f"the {algorithm} import token is {len(token)} characters and not of the form import-token-*"
        )
        tokens.add(token)
        sizes[algorithm] = (params["WrappingKeyAlgorithm"], _wrapping_key_bits(params))
        assert sizes[algorithm] == (algorithm, bits), (
            f"key-cryptogram parameters for {algorithm} carry algorithm and key size {sizes[algorithm]!r}"
        )
    assert len(tokens) == 2, "parameters for two different wrapping algorithms shared one import token"

    got = _refusal(
        lambda: pc.get_parameters_for_import(KeyMaterialType="KEY_CRYPTOGRAM", WrappingKeyAlgorithm="AES_256")
    )
    assert got == ("ValidationException", "WrappingKeyAlgorithm AES_256 is not valid for GetParametersForImport."), (
        f"key-cryptogram parameters for AES_256 answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
