"""decrypt-data-ecdh-shared-information-non-hex-rejected."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from behavioral_harness import tags

CHECK = "decrypt-data-ecdh-shared-information-non-hex-rejected"
GROUP = "validation"
SERVICES = ["payment-cryptography-data"]

MESSAGE = "5061796D656E7420726F756E64747269"
IV = "0F1E2D3C4B5A69788796A5B4C3D2E1F0"
CONTEXT = "7465726D696E616C2D3432"
NON_HEX_CONTEXT = "7465726D696E616C2D4G"
_CURVES = {"secp256r1": "ECC_NIST_P256", "secp384r1": "ECC_NIST_P384", "secp521r1": "ECC_NIST_P521"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_arn(ctx, arn: str) -> str:
    """``arn`` once it is shaped as a payment cryptography key ARN of this account and Region."""
    shape = rf"arn:[^:]+:payment-cryptography:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/[0-9a-z]{{16,64}}"
    assert re.fullmatch(shape, arn), (
        f"a new key's ARN ({len(arn)} chars) is not a key ARN of this account and Region"
    )
    return arn


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; a success raises naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _agreement_key(ctx, pc) -> str:
    """A new ECC P-256 key-agreement key pair held by the service, its deletion registered."""
    arn = pc.create_key(
        Exportable=True,
        KeyAttributes={"KeyAlgorithm": "ECC_NIST_P256", "KeyClass": "ASYMMETRIC_KEY_PAIR",
                       "KeyUsage": "TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT",
                       "KeyModesOfUse": {"DeriveKey": True}},
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-ecdh-")}],
    )["Key"]["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda k=arn: pc.delete_key(KeyIdentifier=k, DeleteKeyInDays=3), "ResourceNotFoundException",
    ))
    return _key_arn(ctx, arn)


def _ca_algorithm(chain_b64: str) -> str:
    """The KeyAlgorithm naming the public key of the issuing certificate in ``chain_b64``."""
    certs = x509.load_pem_x509_certificates(base64.b64decode(chain_b64))
    assert len(certs) == 1, f"expected one issuing certificate in the chain, found {len(certs)}"
    key = certs[0].public_key()
    if isinstance(key, ec.EllipticCurvePublicKey):
        assert key.curve.name in _CURVES, f"the issuing certificate uses curve {key.curve.name!r}"
        return _CURVES[key.curve.name]
    assert isinstance(key, rsa.RSAPublicKey), f"the issuing certificate holds a {type(key).__name__}"
    return f"RSA_{key.key_size}"


def _trust_root(ctx, pc, chain_b64: str) -> str:
    """Imports ``chain_b64`` as a root certificate public key; its deletion is registered."""
    arn = pc.import_key(
        KeyMaterial={"RootCertificatePublicKey": {
            "KeyAttributes": {"KeyAlgorithm": _ca_algorithm(chain_b64), "KeyClass": "PUBLIC_KEY",
                              "KeyUsage": "TR31_S0_ASYMMETRIC_KEY_FOR_DIGITAL_SIGNATURE",
                              "KeyModesOfUse": {"Verify": True}},
            "PublicKeyCertificate": chain_b64,
        }},
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-ecdhca-")}],
    )["Key"]["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda k=arn: pc.delete_key(KeyIdentifier=k, DeleteKeyInDays=3), "ResourceNotFoundException",
    ))
    return _key_arn(ctx, arn)


def _data_key(ctx, pc) -> str:
    """A new AES-128 data encryption key, its deletion registered at once."""
    arn = pc.create_key(
        Exportable=True,
        KeyAttributes={"KeyAlgorithm": "AES_128", "KeyClass": "SYMMETRIC_KEY",
                       "KeyUsage": "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
                       "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True}},
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-ecdhdk-")}],
    )["Key"]["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda k=arn: pc.delete_key(KeyIdentifier=k, DeleteKeyInDays=3), "ResourceNotFoundException",
    ))
    return _key_arn(ctx, arn)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DecryptData checks an ECDH SharedInformation against its hex pattern first: a non-hex value
    fails the pattern, while a hex one passes it and meets the operation's refusal of ECDH keys.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")

    plain_key = _data_key(ctx, pc)
    attrs = {"Symmetric": {"Mode": "CBC", "InitializationVector": IV}}
    sealed = data.encrypt_data(
        KeyIdentifier=plain_key, PlainText=MESSAGE, EncryptionAttributes=attrs,
    )["CipherText"]
    assert len(sealed) == len(MESSAGE) and sealed.upper() != MESSAGE, (
        f"a one-block AES CBC encryption returned {sealed!r}"
    )
    opened = data.decrypt_data(
        KeyIdentifier=plain_key, CipherText=sealed, DecryptionAttributes=attrs,
    )["PlainText"]
    assert opened.upper() == MESSAGE, f"the AES data key decrypted its own ciphertext to {opened!r}"

    sender = _agreement_key(ctx, pc)
    receiver = _agreement_key(ctx, pc)
    sender_cert = pc.get_public_key_certificate(KeyIdentifier=sender)
    sender_ca = _trust_root(ctx, pc, sender_cert["KeyCertificateChain"])
    assert len({plain_key, sender, receiver, sender_ca}) == 4, (
        "four keys created or imported in turn did not get four distinct ARNs"
    )

    def open_derived(info: str) -> dict:
        return data.decrypt_data(
            KeyIdentifier=receiver, CipherText=sealed, DecryptionAttributes=attrs,
            WrappedKey={"WrappedKeyMaterial": {"DiffieHellmanSymmetricKey": {
                "CertificateAuthorityPublicKeyIdentifier": sender_ca,
                "PublicKeyCertificate": sender_cert["KeyCertificate"],
                "KeyAlgorithm": "AES_128",
                "KeyDerivationFunction": "NIST_SP800",
                "KeyDerivationHashAlgorithm": "SHA_256",
                "SharedInformation": info,
            }}},
        )

    got = _refused(lambda: open_derived(NON_HEX_CONTEXT))
    expected = (
        "ValidationException",
        "1 validation error detected. Value at "
        "'/WrappedKey/WrappedKeyMaterial/DiffieHellmanSymmetricKey/SharedInformation' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: "
        "^(?:[0-9a-fA-F][0-9a-fA-F])+$",
    )
    assert got == expected, f"a SharedInformation holding 'G' gave {got!r}, expected {expected!r}"

    neighbour = _refused(lambda: open_derived(CONTEXT))
    assert neighbour == ("ValidationException", "ECDH is not supported for this operation."), (
        f"the all-hex SharedInformation gave {neighbour!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
