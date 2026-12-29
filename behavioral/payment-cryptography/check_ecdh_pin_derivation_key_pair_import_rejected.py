"""ecdh-pin-derivation-key-pair-import-rejected."""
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
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "ecdh-pin-derivation-key-pair-import-rejected"
GROUP = "overly-permissive"
SERVICES = ["payment-cryptography"]

_PAN = "4111111111111111"
_PIN = "8306"
_INFO = "5E6F7A8B"
_WORKING_KEY = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")
_PAD = bytes.fromhex("D1C2B3A4958677685948372A1B0C")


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


def _cmac(key: bytes, data: bytes) -> bytes:
    mac = cmac.CMAC(algorithms.AES(key))
    mac.update(data)
    return mac.finalize()


def _aes_ecb(key: bytes, block: bytes, *, decrypt: bool) -> bytes:
    c = Cipher(algorithms.AES(key), modes.ECB())
    op = c.decryptor() if decrypt else c.encryptor()
    return op.update(block) + op.finalize()


def _tr31_d(kbpk: bytes, key: bytes) -> str:
    """A TR-31 version D block carrying AES-128 data key ``key`` under AES-128 ``kbpk``."""
    header = "D0112D0AB00E0000"
    kbek = _cmac(kbpk, bytes.fromhex("01000000020080"))
    kbmk = _cmac(kbpk, bytes.fromhex("01000100020080"))
    clear = (128).to_bytes(2, "big") + key + _PAD
    mac = _cmac(kbmk, header.encode() + clear)
    enc = Cipher(algorithms.AES(kbek), modes.CBC(mac)).encryptor()
    body = enc.update(clear) + enc.finalize()
    return header + body.hex().upper() + mac.hex().upper()


def _pan_block() -> bytes:
    return bytes.fromhex(f"{len(_PAN) - 12:X}{_PAN}".ljust(32, "0"))


def _pin_block(key: bytes) -> str:
    """An ISO 9564 format 4 PIN block for _PIN and _PAN under ``key``."""
    plain = bytes.fromhex(f"4{len(_PIN):X}{_PIN}".ljust(16, "A")) + _PAD[:8]
    inner = _aes_ecb(key, plain, decrypt=False)
    return _aes_ecb(key, bytes(a ^ b for a, b in zip(inner, _pan_block())), decrypt=False).hex().upper()


def _open_pin(key: bytes, block_hex: str) -> str:
    """The PIN digits of a format 4 block under ``key``."""
    mid = _aes_ecb(key, bytes.fromhex(block_hex), decrypt=True)
    field = _aes_ecb(key, bytes(a ^ b for a, b in zip(mid, _pan_block())), decrypt=True).hex().upper()
    return field[2:2 + int(field[1], 16)]


def _refusal(pc, fn) -> tuple[str, str]:
    """``(code, message)`` of the refused call; a key it unexpectedly imports is deleted, then raised."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    arn = result.get("Key", {}).get("KeyArn")
    if arn:
        _schedule_deletion(pc, arn)()
    raise AssertionError(f"expected the import to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A K3 key pair created with DeriveKeyUsage P0 serves ECDH PIN translation, and ImportKey
    refuses it as the private key for an ECDH TR-31 key block, naming K1 as the allowed usage.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-import.html
    """
    pc = ctx.client("payment-cryptography")
    pcd = ctx.client("payment-cryptography-data")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = _certificate("sim2real-p0-ca", ca_key.public_key(), "sim2real-p0-ca", ca_key, ca=True)
    party_key = ec.generate_private_key(ec.SECP256R1())
    party_cert = _certificate("sim2real-p0-party", party_key.public_key(), "sim2real-p0-ca",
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
    k3_arn = pair["KeyArn"]
    ctx.on_cleanup(_schedule_deletion(pc, k3_arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-zA-Z]{{16,64}}",
        k3_arn,
    ), f"CreateKey returned a KeyArn of unexpected shape: {k3_arn!r}"

    leaf = x509.load_pem_x509_certificate(
        base64.b64decode(pc.get_public_key_certificate(KeyIdentifier=k3_arn)["KeyCertificate"])
    )
    shared = party_key.exchange(ec.ECDH(), leaf.public_key())
    derived = ConcatKDFHash(algorithm=hashes.SHA256(), length=16,
                            otherinfo=bytes.fromhex(_INFO)).derive(shared)
    ecdh = {
        "CertificateAuthorityPublicKeyIdentifier": root["KeyArn"],
        "PublicKeyCertificate": _pem_b64(party_cert),
        "KeyAlgorithm": "AES_128",
        "KeyDerivationFunction": "NIST_SP800",
        "KeyDerivationHashAlgorithm": "SHA_256",
        "SharedInformation": _INFO,
    }

    # Positive control: the same pair, certificate and derivation serve the P0 purpose.
    wrapped = {"WrappedKeyMaterial": {"DiffieHellmanSymmetricKey": ecdh}}
    fmt4 = {"IsoFormat4": {"PrimaryAccountNumber": _PAN}}
    block = _pin_block(derived)
    translated = pcd.translate_pin_data(
        IncomingKeyIdentifier=k3_arn, IncomingWrappedKey=wrapped,
        IncomingTranslationAttributes=fmt4,
        OutgoingKeyIdentifier=k3_arn, OutgoingWrappedKey=wrapped,
        OutgoingTranslationAttributes=fmt4,
        EncryptedPinBlock=block,
    )["PinBlock"]
    assert _open_pin(derived, translated) == _PIN, (
        f"ECDH PIN translation under the P0 pair returned a block holding "
        f"{_open_pin(derived, translated)!r}, expected {_PIN!r}"
    )

    code, message = _refusal(pc, lambda: pc.import_key(
        KeyMaterial={"DiffieHellmanTr31KeyBlock": {
            "PrivateKeyIdentifier": k3_arn,
            "CertificateAuthorityPublicKeyIdentifier": root["KeyArn"],
            "PublicKeyCertificate": _pem_b64(party_cert),
            "DeriveKeyAlgorithm": "AES_128",
            "KeyDerivationFunction": "NIST_SP800",
            "KeyDerivationHashAlgorithm": "SHA_256",
            "DerivationData": {"SharedInformation": _INFO},
            "WrappedKeyBlock": _tr31_d(derived, _WORKING_KEY),
        }},
        Tags=tag,
    ))
    assert (code, message) == (
        "ValidationException",
        "DeriveKeyUsage for the asymmetric key is not supported for the operation. "
        "The allowed DeriveKeyUsage is TR31_K1_KEY_BLOCK_PROTECTION_KEY.",
    ), (
        f"importing through the P0 pair was refused with {code!r}: {message!r}"
    )

    working_kcv = _cmac(_WORKING_KEY, bytes(16))[:3].hex().upper()
    listed = [
        k["KeyArn"]
        for page in pc.get_paginator("list_keys").paginate(KeyState="CREATE_COMPLETE")
        for k in page["Keys"]
        if k.get("KeyCheckValue", "").upper() == working_kcv
    ]
    assert listed == [], f"{len(listed)} key(s) carrying the refused key's KCV exist after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
