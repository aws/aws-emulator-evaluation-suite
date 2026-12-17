"""public-key-fingerprint-is-the-md5-of-its-der-value-and-the-default-window-returns-the-current-key."""

from __future__ import annotations

import datetime
import hashlib
import re

from behavioral_harness import tags

CHECK = "public-key-fingerprint-is-the-md5-of-its-der-value-and-the-default-window-returns-the-current-key"
GROUP = "digest"
SERVICES = ["cloudtrail"]


def _der_item(buf: bytes, pos: int) -> tuple[int, bytes, int]:
    """One DER TLV at ``pos``: (tag, content, position after it)."""
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    return tag, buf[pos:pos + length], pos + length


def _rsa_public_key(der: bytes) -> tuple[int, int]:
    """(modulus bit length, exponent) of a PKCS#1 RSAPublicKey; raises on any other structure."""
    tag, body, end = _der_item(der, 0)
    assert tag == 0x30 and end == len(der), f"key is not one DER SEQUENCE: tag {tag:#x}, end {end}/{len(der)}"
    t1, modulus, p = _der_item(body, 0)
    t2, exponent, p = _der_item(body, p)
    assert (t1, t2, p) == (0x02, 0x02, len(body)), f"SEQUENCE holds {(t1, t2)} ending at {p}/{len(body)}"
    return int.from_bytes(modulus, "big").bit_length(), int.from_bytes(exponent, "big")


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListPublicKeys call with no StartTime returns the current key, whose validity covers now,
    and each key's Fingerprint is the hex MD5 of its DER RSA public key; the same key and
    fingerprint come back for an explicit window ending now.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_ListPublicKeys.html
    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-digest-file-structure.html
    """
    ct = ctx.client("cloudtrail")

    before = datetime.datetime.now(datetime.timezone.utc)
    current = ct.list_public_keys()["PublicKeyList"]
    after = datetime.datetime.now(datetime.timezone.utc)
    assert len(current) >= 1, f"a call with no StartTime returned no key: {current!r}"

    for key in current:
        value = key["Value"]
        fingerprint = key["Fingerprint"]
        assert re.fullmatch(r"[0-9a-f]{32}", fingerprint), f"fingerprint is not 32 hex digits: {fingerprint!r}"
        assert fingerprint == hashlib.md5(value).hexdigest(), (
            f"fingerprint {fingerprint!r} is not the MD5 of the key value "
            f"({hashlib.md5(value).hexdigest()!r})"
        )
        bits, exponent = _rsa_public_key(value)
        assert bits >= 2048 and exponent == 65537, f"key is RSA-{bits} with exponent {exponent}"
        start, end = key["ValidityStartTime"], key["ValidityEndTime"]
        assert start <= after and end >= before, (
            f"the current key's validity {start.isoformat()}..{end.isoformat()} does not cover the call "
            f"at {before.isoformat()}"
        )

    window = ct.list_public_keys(
        StartTime=before - datetime.timedelta(hours=1), EndTime=after
    )["PublicKeyList"]
    windowed = {k["Fingerprint"]: k["Value"] for k in window}
    for key in current:
        assert windowed.get(key["Fingerprint"]) == key["Value"], (
            f"the current key {key['Fingerprint']!r} is missing from the window ending now, "
            f"which lists {sorted(windowed)!r}"
        )
    for fp, value in windowed.items():
        assert fp == hashlib.md5(value).hexdigest(), f"a windowed key's fingerprint {fp!r} is not its MD5"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
