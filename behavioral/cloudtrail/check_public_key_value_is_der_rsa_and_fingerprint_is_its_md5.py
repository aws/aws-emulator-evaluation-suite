"""public-key-value-is-der-rsa-and-fingerprint-is-its-md5."""
from __future__ import annotations

import datetime
import hashlib

from behavioral_harness import tags

CHECK = "public-key-value-is-der-rsa-and-fingerprint-is-its-md5"
GROUP = "digest-keys"
SERVICES = ["cloudtrail"]


def _der_element(buf: bytes, pos: int) -> tuple[int, bytes, int]:
    """Read one DER element at ``pos``: (tag, content, position after it)."""
    tag = buf[pos]
    first = buf[pos + 1]
    pos += 2
    if first & 0x80:
        width = first & 0x7F
        length = int.from_bytes(buf[pos : pos + width], "big")
        pos += width
    else:
        length = first
    return tag, buf[pos : pos + length], pos + length


def _rsa_numbers(der: bytes) -> tuple[int, int]:
    """Parse a PKCS #1 RSAPublicKey (SEQUENCE of modulus and exponent); the whole blob must be used."""
    tag, body, end = _der_element(der, 0)
    assert tag == 0x30 and end == len(der), (
        f"key value is not one DER SEQUENCE spanning the blob: tag {tag:#x}, "
        f"consumed {end} of {len(der)} bytes"
    )
    n_tag, n_raw, pos = _der_element(body, 0)
    e_tag, e_raw, pos = _der_element(body, pos)
    assert (n_tag, e_tag, pos) == (0x02, 0x02, len(body)), (
        f"RSAPublicKey must hold exactly two INTEGERs; got tags {n_tag:#x}, {e_tag:#x} "
        f"and {len(body) - pos} trailing bytes"
    )
    return int.from_bytes(n_raw, "big"), int.from_bytes(e_raw, "big")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPublicKeys over an explicit start and end time returns keys valid in that window,
    each a DER PKCS #1 RSA key whose Fingerprint is the hex MD5 of the key bytes.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-custom-validation.html
    """
    ct = ctx.client("cloudtrail")
    end = datetime.datetime.now(datetime.timezone.utc)
    start = end - datetime.timedelta(days=3)

    keys = []
    token = None
    while True:
        kwargs = {"StartTime": start, "EndTime": end}
        if token:
            kwargs["NextToken"] = token
        page = ct.list_public_keys(**kwargs)
        keys.extend(page["PublicKeyList"])
        token = page.get("NextToken")
        if not token:
            break
    assert keys, f"no digest-signing key was returned for a three-day window ending now: {keys!r}"

    fingerprints = set()
    for key in keys:
        value = key["Value"]
        assert isinstance(value, bytes) and value, f"key Value is not non-empty bytes: {value!r}"
        assert key["ValidityStartTime"] <= end and key["ValidityEndTime"] >= start, (
            f"key valid {key['ValidityStartTime']!r}..{key['ValidityEndTime']!r} does not "
            f"overlap the requested window {start!r}..{end!r}"
        )
        expected_fp = hashlib.md5(value).hexdigest()
        assert key["Fingerprint"] == expected_fp, (
            f"Fingerprint {key['Fingerprint']!r} is not the MD5 of the key bytes {expected_fp!r}"
        )
        modulus, exponent = _rsa_numbers(value)
        assert exponent > 1 and exponent % 2 == 1, (
            f"public exponent {exponent} is not odd and above 1"
        )
        assert modulus.bit_length() >= 2048 and modulus % 2 == 1, (
            f"RSA modulus of {modulus.bit_length()} bits is not an odd number of at least 2048 bits"
        )
        fingerprints.add(key["Fingerprint"])
    assert len(fingerprints) == len(keys), (
        f"{len(keys)} keys carry only {len(fingerprints)} distinct fingerprints"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
