"""ecdh-party-certificate-from-other-ca-rejected."""
from __future__ import annotations

import base64
import datetime
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "ecdh-party-certificate-from-other-ca-rejected"
GROUP = "overly-permissive"
SERVICES = ["payment-cryptography"]

_PAN = "5100990011223344"
_PIN = "290417"
_INFO = "C0FFEE01"
_TRAILER = bytes.fromhex("6A1F9E2B47D85C03")
_CA_NAME = "sim2real-trust-ca"


def _pem_b64(cert: x509.Certificate) -> str:
    return base64.b64encode(cert.public_bytes(serialization.Encoding.PEM)).decode()


def _cert(cn: str, public_key, issuer_cn: str, signer, *, ca: bool) -> x509.Certificate:
    """A certificate for ``public_key`` under ``signer``; a CA or a key-agreement leaf."""
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=ca, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=not ca, key_cert_sign=ca, crl_sign=ca,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(signer, hashes.SHA256())
    )


def _schedule_deletion(pc, arn: str):
    """Schedule ``arn`` for deletion at the 3-day minimum and read back DELETE_PENDING."""

    def undo() -> None:
        try:
            pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException":
                raise
        state = pc.get_key(KeyIdentifier=arn)["Key"]["KeyState"]
        if state != "DELETE_PENDING":
            raise AssertionError(f"key left in state {state!r} after DeleteKey, not DELETE_PENDING")

    return undo


def _ecb(key: bytes, data: bytes, *, decrypt: bool) -> bytes:
    c = Cipher(algorithms.AES(key), modes.ECB())
    op = c.decryptor() if decrypt else c.encryptor()
    return op.update(data) + op.finalize()


def _pan16() -> bytes:
    return bytes.fromhex(f"{len(_PAN) - 12:X}{_PAN}".ljust(32, "0"))


def _seal(key: bytes) -> str:
    """ISO 9564 format 4: encipher the PIN field, add the PAN field, encipher again."""
    field = bytes.fromhex(f"4{len(_PIN):X}{_PIN}".ljust(16, "A")) + _TRAILER
    once = _ecb(key, field, decrypt=False)
    return _ecb(key, bytes(a ^ b for a, b in zip(once, _pan16())), decrypt=False).hex().upper()


def _unseal(key: bytes, block: str) -> str:
    once = bytes(a ^ b for a, b in zip(_ecb(key, bytes.fromhex(block), decrypt=True), _pan16()))
    field = _ecb(key, once, decrypt=True).hex().upper()
    return field[2:2 + int(field[1], 16)]


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refused call; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the translation to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ECDH PIN translation trusts only a counterparty certificate the named imported root CA
    signed: the same public key certified by another CA is refused, and the trusted one serves.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_TranslatePinData.html
    """
    pc = ctx.client("payment-cryptography")
    pcd = ctx.client("payment-cryptography-data")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    trusted_ca = ec.generate_private_key(ec.SECP256R1())
    trusted_cert = _cert(_CA_NAME, trusted_ca.public_key(), _CA_NAME, trusted_ca, ca=True)
    # Same subject and issuer name as the trusted CA, different signing key.
    other_ca = ec.generate_private_key(ec.SECP256R1())
    party = ec.generate_private_key(ec.SECP256R1())
    good_leaf = _cert("sim2real-trust-party", party.public_key(), _CA_NAME, trusted_ca, ca=False)
    rogue_leaf = _cert("sim2real-trust-party", party.public_key(), _CA_NAME, other_ca, ca=False)

    root = pc.import_key(
        KeyMaterial={"RootCertificatePublicKey": {
            "KeyAttributes": {
                "KeyAlgorithm": "ECC_NIST_P256",
                "KeyClass": "PUBLIC_KEY",
                "KeyModesOfUse": {"Verify": True},
                "KeyUsage": "TR31_S0_ASYMMETRIC_KEY_FOR_DIGITAL_SIGNATURE",
            },
            "PublicKeyCertificate": _pem_b64(trusted_cert),
        }},
        Tags=tag,
    )["Key"]
    ctx.on_cleanup(_schedule_deletion(pc, root["KeyArn"]))

    pair = pc.create_key(
        KeyAttributes={
            "KeyAlgorithm": "ECC_NIST_P256",
            "KeyClass": "ASYMMETRIC_KEY_PAIR",
            "KeyModesOfUse": {"DeriveKey": True},
            "KeyUsage": "TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT",
        },
        DeriveKeyUsage="TR31_P0_PIN_ENCRYPTION_KEY",
        Exportable=True,
        Tags=tag,
    )["Key"]
    k3 = pair["KeyArn"]
    ctx.on_cleanup(_schedule_deletion(pc, k3))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-zA-Z]{{16,64}}",
        k3,
    ), f"CreateKey returned a KeyArn of unexpected shape: {k3!r}"

    service_cert = x509.load_pem_x509_certificate(
        base64.b64decode(pc.get_public_key_certificate(KeyIdentifier=k3)["KeyCertificate"])
    )
    secret = party.exchange(ec.ECDH(), service_cert.public_key())
    derived = X963KDF(algorithm=hashes.SHA256(), length=16,
                      sharedinfo=bytes.fromhex(_INFO)).derive(secret)
    block = _seal(derived)
    fmt4 = {"IsoFormat4": {"PrimaryAccountNumber": _PAN}}

    def translate(leaf: x509.Certificate) -> dict:
        wrapped = {"WrappedKeyMaterial": {"DiffieHellmanSymmetricKey": {
            "CertificateAuthorityPublicKeyIdentifier": root["KeyArn"],
            "PublicKeyCertificate": _pem_b64(leaf),
            "KeyAlgorithm": "AES_128",
            "KeyDerivationFunction": "ANSI_X963",
            "KeyDerivationHashAlgorithm": "SHA_256",
            "SharedInformation": _INFO,
        }}}
        return pcd.translate_pin_data(
            IncomingKeyIdentifier=k3, IncomingWrappedKey=wrapped,
            IncomingTranslationAttributes=fmt4,
            OutgoingKeyIdentifier=k3, OutgoingWrappedKey=wrapped,
            OutgoingTranslationAttributes=fmt4,
            EncryptedPinBlock=block,
        )

    before = _unseal(derived, translate(good_leaf)["PinBlock"])
    assert before == _PIN, f"the trusted certificate's translation holds PIN {before!r}, not {_PIN!r}"

    code, message = _refused(lambda: translate(rogue_leaf))
    assert (code, message) == ("ValidationException", "Invalid certificate chain provided."), (
        f"a certificate from another CA was refused with {code!r}: {message!r}"
    )

    after = _unseal(derived, translate(good_leaf)["PinBlock"])
    assert after == _PIN, f"after the refusal the trusted certificate's translation holds {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
