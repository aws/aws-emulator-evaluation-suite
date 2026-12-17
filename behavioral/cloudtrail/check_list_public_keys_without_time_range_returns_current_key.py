"""list-public-keys-without-time-range-returns-current-key."""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "list-public-keys-without-time-range-returns-current-key"
GROUP = "log-file-validation"
SERVICES = ["cloudtrail"]


def _der_item(buf: bytes, pos: int):
    """(tag, content start, content end) of the DER item at ``pos``."""
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        width = length & 0x7F
        length = int.from_bytes(buf[pos:pos + width], "big")
        pos += width
    return tag, pos, pos + length


def _rsa_public_key(der: bytes):
    """(modulus, exponent) of a PKCS#1 RSAPublicKey; raises when the bytes are not one."""
    tag, start, end = _der_item(der, 0)
    assert tag == 0x30 and end == len(der), f"key is not one DER SEQUENCE: tag {tag:#x}, end {end}/{len(der)}"
    tag_n, n_start, n_end = _der_item(der, start)
    tag_e, e_start, e_end = _der_item(der, n_end)
    assert (tag_n, tag_e) == (0x02, 0x02) and e_end == end, (
        f"RSAPublicKey must hold exactly two INTEGERs, got tags {tag_n:#x}, {tag_e:#x}"
    )
    return int.from_bytes(der[n_start:n_end], "big"), int.from_bytes(der[e_start:e_end], "big")


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """ListPublicKeys with no time range answers with the key valid now: a PKCS#1 RSA key whose
    fingerprint is the MD5 of its bytes, also listed for an explicit window ending now.
    """
    ct = ctx.client("cloudtrail")

    before = datetime.now(timezone.utc)
    current = ct.list_public_keys()["PublicKeyList"]
    after = datetime.now(timezone.utc)
    assert current, "a call with no StartTime or EndTime must return the current key, got none"

    for key in current:
        assert key["ValidityStartTime"] <= after and key["ValidityEndTime"] >= before, (
            f"key validity {key['ValidityStartTime']} .. {key['ValidityEndTime']} does not cover "
            f"the call made between {before} and {after}"
        )
        modulus, exponent = _rsa_public_key(key["Value"])
        assert modulus.bit_length() >= 2048 and exponent % 2 == 1, (
            f"RSA key has a {modulus.bit_length()}-bit modulus and exponent {exponent}"
        )
        digest = hashlib.md5(key["Value"]).hexdigest()
        assert key["Fingerprint"] == digest, (
            f"fingerprint {key['Fingerprint']!r} is not the MD5 of the key bytes ({digest!r})"
        )

    windowed = ct.list_public_keys(StartTime=before - timedelta(hours=1), EndTime=before)["PublicKeyList"]
    current_prints = {k["Fingerprint"] for k in current}
    window_prints = {k["Fingerprint"] for k in windowed}
    assert current_prints <= window_prints, (
        f"current keys {sorted(current_prints)} are missing from the last hour's keys {sorted(window_prints)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
