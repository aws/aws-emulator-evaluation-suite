"""advanced-securestring-is-an-envelope-whose-data-key-only-the-chosen-key-opens."""

from __future__ import annotations

import base64
import struct

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from behavioral_harness import tags

CHECK = "advanced-securestring-is-an-envelope-whose-data-key-only-the-chosen-key-opens"
GROUP = "parameter-store"
SERVICES = ["kms", "ssm"]

#: Larger than a standard parameter may hold, so only the advanced tier can store it.
_SECRET = ("sim2real-envelope-" * 260)[:4500]
#: Message format version -> length of its message id; suite id -> HKDF hash of version 1.
_ID_LEN = {1: 16, 2: 32}
_V1_HKDF = {0x0178: hashes.SHA256, 0x0378: hashes.SHA384}
_V2_SUITES = (0x0478, 0x0578)
_FRAME = b"AWSKMSEncryptionClient Frame"
_FINAL = b"AWSKMSEncryptionClient Final Frame"


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


class _Reader:
    """Big-endian cursor over the encrypted message."""

    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        chunk = self.data[self.pos:self.pos + n]
        assert len(chunk) == n, f"message ends at byte {len(self.data)}, needed {self.pos + n}"
        self.pos += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def short_bytes(self) -> bytes:
        return self.take(self.u16())


def _context(raw: bytes) -> dict[str, str]:
    if not raw:
        return {}
    r = _Reader(raw)
    pairs = [(r.short_bytes().decode(), r.short_bytes().decode()) for _ in range(r.u16())]
    return dict(pairs)


def _parse(blob: bytes) -> dict:
    """Header fields of an encrypted message, plus where its body starts."""
    r = _Reader(blob)
    version = r.u8()
    assert version in _ID_LEN, f"unknown message format version {version!r}"
    if version == 1:
        kind = r.u8()
        assert kind == 0x80, f"version 1 message type must be 0x80; got {kind:#x}"
    suite = r.u16()
    message_id = r.take(_ID_LEN[version])
    context = _context(r.short_bytes())
    wrapped = [(r.short_bytes().decode(), r.short_bytes(), r.short_bytes())
               for _ in range(r.u16())]
    content_type = r.u8()
    if version == 1:
        r.take(4)
        iv_len = r.u8()
    frame_len = r.u32()
    suite_data = r.take(32) if version == 2 else b""
    header_end = r.pos
    header_iv = r.take(iv_len) if version == 1 else bytes(12)
    header_tag = r.take(16)
    return {
        "version": version, "suite": suite, "message_id": message_id, "context": context,
        "wrapped": wrapped, "content_type": content_type, "frame_len": frame_len,
        "suite_data": suite_data, "header": blob[:header_end], "header_iv": header_iv,
        "header_tag": header_tag, "body": r,
    }


def _derive(msg: dict, data_key: bytes) -> bytes:
    """The content key; a version 2 message must also carry the matching key commitment."""
    if msg["version"] == 2:
        assert msg["suite"] in _V2_SUITES, f"unknown version 2 suite {msg['suite']:#06x}"
        suite_id = struct.pack(">H", msg["suite"])

        def hkdf(info: bytes) -> bytes:
            return HKDF(hashes.SHA512(), 32, msg["message_id"], info).derive(data_key)

        commit = hkdf(b"COMMITKEY")
        assert commit == msg["suite_data"], "the header's key commitment does not match the data key"
        return hkdf(suite_id + b"DERIVEKEY")
    algo = _V1_HKDF.get(msg["suite"])
    assert algo is not None, f"unknown version 1 suite {msg['suite']:#06x}"
    info = struct.pack(">H", msg["suite"]) + msg["message_id"]
    return HKDF(algo(), 32, None, info).derive(data_key)


def _open_body(msg: dict, content_key: bytes) -> bytes:
    """Authenticate the header, then decrypt every frame through the final one."""
    gcm = AESGCM(content_key)
    gcm.decrypt(msg["header_iv"], msg["header_tag"], msg["header"])
    assert msg["content_type"] == 2, f"expected a framed body; content type {msg['content_type']!r}"
    r, out, seq = msg["body"], [], 1
    while True:
        first = r.u32()
        final = first == 0xFFFFFFFF
        number = r.u32() if final else first
        assert number == seq, f"frame {number} arrived where frame {seq} belongs"
        iv = r.take(12)
        size = r.u32() if final else msg["frame_len"]
        sealed = r.take(size + 16)
        aad = msg["message_id"] + (_FINAL if final else _FRAME) + struct.pack(">IQ", seq, size)
        out.append(gcm.decrypt(iv, sealed, aad))
        if final:
            return b"".join(out)
        seq += 1


def _refused(fn) -> tuple[str, str]:
    """(code, message) of a call that must be refused; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused; it returned {sorted(answer)!r}")


def _new_key(ctx, kms, purpose: str) -> str:
    arn = kms.create_key(
        Description=f"sim2real {purpose} key for an advanced SecureString",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda: _schedule_key_deletion(kms, KeyId=arn, PendingWindowInDays=7))
    return arn


def _drop(ssm, name: str) -> None:
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An advanced SecureString is stored as an envelope: its data key is wrapped by the chosen KMS
    key under the parameter's ARN as context, and that data key alone decrypts the stored value.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html
    Reference: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/message-format.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    ssm = ctx.client("ssm")
    key = _new_key(ctx, kms, "chosen")
    other = _new_key(ctx, kms, "unrelated")

    name = "/" + ctx.unique_name("sim2real-xsvc-envelope-") + "/secret"
    _on_cleanup(ctx, lambda: _drop(ssm, name))
    put = ssm.put_parameter(Name=name, Value=_SECRET, Type="SecureString", KeyId=key,
                            Tier="Advanced", Tags=[{"Key": "sim2real", "Value": CHECK}])
    assert (put["Version"], put["Tier"]) == (1, "Advanced"), f"PutParameter returned {put!r}"

    plain = ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]
    assert plain["Value"] == _SECRET, (
        f"GetParameter WithDecryption returned {len(plain['Value'])} chars, not the stored secret"
    )

    stored = ssm.get_parameter(Name=name, WithDecryption=False)["Parameter"]
    msg = _parse(base64.b64decode(stored["Value"]))
    assert msg["context"].get("PARAMETER_ARN") == stored["ARN"], (
        f"the envelope's encryption context must name the parameter ARN; keys present "
        f"{sorted(msg['context'])!r}"
    )
    providers = [(provider, info.decode()) for provider, info, _ in msg["wrapped"]]
    assert providers == [("aws-kms", key)], (
        f"the envelope must hold one data key wrapped by the chosen KMS key; got "
        f"{[(p, i == key) for p, i in providers]!r}"
    )

    wrapped_key = msg["wrapped"][0][2]
    wrong = _refused(lambda: kms.decrypt(CiphertextBlob=wrapped_key, KeyId=other,
                                         EncryptionContext=msg["context"]))
    expected = ("IncorrectKeyException",
                "The key ID in the request does not identify a CMK that can perform this "
                "operation.")
    assert wrong == expected, (
        f"Decrypt of the wrapped data key naming another KMS key must be refused with "
        f"{expected!r}; got {wrong!r}"
    )
    opened = kms.decrypt(CiphertextBlob=wrapped_key, KeyId=key, EncryptionContext=msg["context"])
    assert opened["KeyId"] == key, "the wrapped data key must open under the chosen KMS key"
    data_key = opened["Plaintext"]
    assert len(data_key) == 32, f"the data key must be 256 bits; got {len(data_key) * 8}"

    recovered = _open_body(msg, _derive(msg, data_key)).decode()
    assert recovered == _SECRET, (
        f"the envelope body decrypted to {len(recovered)} chars that differ from the secret"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
