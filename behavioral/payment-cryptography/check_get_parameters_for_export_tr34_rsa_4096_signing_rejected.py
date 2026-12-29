"""get-parameters-for-export-tr34-rsa-4096-signing-rejected."""
from __future__ import annotations

import base64
import re

from behavioral_harness import tags
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

CHECK = "get-parameters-for-export-tr34-rsa-4096-signing-rejected"
GROUP = "export-parameters"
SERVICES = ["payment-cryptography"]


def _decoded_cert(encoded: str) -> x509.Certificate:
    """Parse a certificate delivered as base64-wrapped PEM."""
    return x509.load_pem_x509_certificate(base64.b64decode(encoded))


def _export_params(pc, algorithm: str) -> dict:
    return pc.get_parameters_for_export(KeyMaterialType="TR34_KEY_BLOCK",
                                        SigningKeyAlgorithm=algorithm)


def _check_signing_material(issued: dict) -> None:
    """The export token is well formed and the signing certificate is RSA 2048, root-issued."""
    assert issued["SigningKeyAlgorithm"] == "RSA_2048", (
        f"the export parameters name signing algorithm {issued['SigningKeyAlgorithm']!r}"
    )
    token = issued["ExportToken"]
    assert re.fullmatch(r"export-token-[0-9a-zA-Z]{16,64}", token), (
        f"the export token has shape {token[:13]!r}... of {len(token)} characters"
    )
    signing = _decoded_cert(issued["SigningKeyCertificate"])
    chain_root = _decoded_cert(issued["SigningKeyCertificateChain"])
    signing.verify_directly_issued_by(chain_root)
    key = signing.public_key()
    assert isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048, (
        f"the signing certificate carries {type(key).__name__} of "
        f"{getattr(key, 'key_size', None)!r} bits, expected RSA 2048"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """GetParametersForExport for a TR-34 key block refuses an RSA_4096 signing key with
    ValidationException; RSA_2048 yields a token and a 2048-bit certificate issued by the chain.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_GetParametersForExport.html
    """
    pc = ctx.client("payment-cryptography")

    _check_signing_material(_export_params(pc, "RSA_2048"))

    try:
        issued = _export_params(pc, "RSA_4096")
    except ClientError as exc:
        error = exc.response["Error"]
    else:
        raise AssertionError(f"TR-34 export parameters for RSA_4096 were issued: {sorted(issued)!r}")
    expected = "SigningKeyAlgorithm RSA_4096 is not valid for GetParametersForExport."
    assert (error.get("Code"), error.get("Message")) == ("ValidationException", expected), (
        f"an RSA_4096 TR-34 export request gave {error!r}, expected ValidationException "
        f"{expected!r}"
    )

    _check_signing_material(_export_params(pc, "RSA_2048"))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
