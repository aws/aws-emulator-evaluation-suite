"""ecdh-pin-translation-matches-counterparty-derived-keys."""
from __future__ import annotations

import base64
import datetime
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import cmac, hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "ecdh-pin-translation-matches-counterparty-derived-keys"
GROUP = "data-plane"
SERVICES = ["payment-cryptography"]

_PAN = "4111111111111111"
_PIN = "47152"
_FILL = bytes.fromhex("3C5A96E1077B2DF4")


def _pem_b64(cert: x509.Certificate) -> str:
    return base64.b64encode(cert.public_bytes(serialization.Encoding.PEM)).decode()


def _certificate(cn: str, public_key, issuer_cn: str, signer, *, ca: bool) -> x509.Certificate:
    """An X.509 certificate for ``public_key`` issued under ``signer``."""
    now = datetime.datetime.now(datetime.timezone.utc)
    usage = x509.KeyUsage(
        digital_signature=ca, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=not ca, key_cert_sign=ca, crl_sign=ca,
        encipher_only=False, decipher_only=False,
    )
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(usage, critical=True)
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


def _derive(z: bytes, kdf: str, info_hex: str) -> bytes:
    """The AES-128 key the counterparty derives from the ECDH shared secret ``z``."""
    if kdf == "NIST_SP800":
        fn = ConcatKDFHash(algorithm=hashes.SHA256(), length=16, otherinfo=bytes.fromhex(info_hex))
    else:
        fn = X963KDF(algorithm=hashes.SHA256(), length=16, sharedinfo=bytes.fromhex(info_hex))
    return fn.derive(z)


def _aes(key: bytes, block: bytes, *, decrypt: bool) -> bytes:
    c = Cipher(algorithms.AES(key), modes.ECB())
    op = c.decryptor() if decrypt else c.encryptor()
    return op.update(block) + op.finalize()


def _pan_field() -> bytes:
    digits = f"{len(_PAN) - 12:X}{_PAN}"
    return bytes.fromhex(digits.ljust(32, "0"))


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _format4_encipher(key: bytes) -> str:
    """An ISO 9564 format 4 PIN block for _PIN and _PAN under ``key``."""
    plain = bytes.fromhex(f"4{len(_PIN):X}{_PIN}".ljust(16, "A")) + _FILL
    inner = _aes(key, plain, decrypt=False)
    return _aes(key, _xor(inner, _pan_field()), decrypt=False).hex().upper()


def _format4_pin(key: bytes, block_hex: str) -> str:
    """The control nibble and PIN digits recovered from a format 4 block under ``key``."""
    inner = _xor(_aes(key, bytes.fromhex(block_hex), decrypt=True), _pan_field())
    field = _aes(key, inner, decrypt=True).hex().upper()
    return field[0] + field[2:2 + int(field[1], 16)]


def _cmac_kcv(key: bytes) -> str:
    mac = cmac.CMAC(algorithms.AES(key))
    mac.update(bytes(16))
    return mac.finalize()[:3].hex().upper()


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A K3 key pair created for P0 derivation agrees through ECDH on the same AES keys a
    certified counterparty derives, so a PIN block it enciphers translates to one it can open.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/create-keys.html
    """
    pc = ctx.client("payment-cryptography")
    pcd = ctx.client("payment-cryptography-data")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = _certificate("sim2real-pin-ca", ca_key.public_key(), "sim2real-pin-ca", ca_key, ca=True)
    party_key = ec.generate_private_key(ec.SECP256R1())
    party_cert = _certificate("sim2real-pin-party", party_key.public_key(), "sim2real-pin-ca",
                              ca_key, ca=False)

    root = pc.import_key(
        KeyMaterial={"RootCertificatePublicKey": {
            "KeyAttributes": {
                "KeyAlgorithm": "ECC_NIST_P256",
                "KeyClass": "PUBLIC_KEY",
                "KeyModesOfUse": {"Verify": True},
                "KeyUsage": "TR31_S0_ASYMMETRIC_KEY_FOR_DIGITAL_SIGNATURE",
            },
            "PublicKeyCertificate": _pem_b64(ca_cert),
        }},
        Tags=tag,
    )["Key"]
    ctx.on_cleanup(_schedule_deletion(pc, root["KeyArn"]))

    agreement = pc.create_key(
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
    k3_arn = agreement["KeyArn"]
    ctx.on_cleanup(_schedule_deletion(pc, k3_arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-zA-Z]{{16,64}}",
        k3_arn,
    ), f"CreateKey returned a KeyArn of unexpected shape: {k3_arn!r}"

    leaf = x509.load_pem_x509_certificate(
        base64.b64decode(pc.get_public_key_certificate(KeyIdentifier=k3_arn)["KeyCertificate"])
    )
    z = party_key.exchange(ec.ECDH(), leaf.public_key())

    def ecdh(kdf: str, info: str) -> dict:
        return {
            "WrappedKeyMaterial": {"DiffieHellmanSymmetricKey": {
                "CertificateAuthorityPublicKeyIdentifier": root["KeyArn"],
                "PublicKeyCertificate": _pem_b64(party_cert),
                "KeyAlgorithm": "AES_128",
                "KeyDerivationFunction": kdf,
                "KeyDerivationHashAlgorithm": "SHA_256",
                "SharedInformation": info,
            }},
            "KeyCheckValueAlgorithm": "CMAC",
        }

    incoming_key = _derive(z, "NIST_SP800", "A1B2C3D4")
    outgoing_key = _derive(z, "ANSI_X963", "0F1E2D3C4B5A")
    fmt4 = {"IsoFormat4": {"PrimaryAccountNumber": _PAN}}

    out = pcd.translate_pin_data(
        IncomingKeyIdentifier=k3_arn,
        IncomingWrappedKey=ecdh("NIST_SP800", "A1B2C3D4"),
        IncomingTranslationAttributes=fmt4,
        OutgoingKeyIdentifier=k3_arn,
        OutgoingWrappedKey=ecdh("ANSI_X963", "0F1E2D3C4B5A"),
        OutgoingTranslationAttributes=fmt4,
        EncryptedPinBlock=_format4_encipher(incoming_key),
    )
    recovered = _format4_pin(outgoing_key, out["PinBlock"])
    assert recovered == "4" + _PIN, (
        f"the translated block opened under the counterparty's X9.63 key gave {recovered!r}, "
        f"expected format 4 control nibble and PIN {'4' + _PIN!r}"
    )
    assert out["KeyCheckValue"].upper() == _cmac_kcv(outgoing_key), (
        f"TranslatePinData reported KCV {out['KeyCheckValue']!r}; the outgoing derived key's "
        f"CMAC KCV is {_cmac_kcv(outgoing_key)!r}"
    )
    assert recovered != _format4_pin(incoming_key, out["PinBlock"]), (
        "the outgoing block also opens under the incoming key: SharedInformation and the KDF "
        "did not change the derived key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
