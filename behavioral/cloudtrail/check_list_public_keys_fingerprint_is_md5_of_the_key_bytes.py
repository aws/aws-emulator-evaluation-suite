"""list-public-keys-fingerprint-is-md5-of-the-key-bytes."""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

from behavioral_harness import tags

CHECK = "list-public-keys-fingerprint-is-md5-of-the-key-bytes"
GROUP = "digest-keys"
SERVICES = ["cloudtrail"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each digest-signing public key ListPublicKeys returns is an RSA key whose Value is its exact
    PKCS#1 DER encoding, with a Fingerprint that is the hex MD5 of those bytes and a validity window
    that runs forward.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-custom-validation.html
    """
    ct = ctx.client("cloudtrail")
    now = datetime.now(timezone.utc)
    keys = ct.list_public_keys(StartTime=now - timedelta(days=30), EndTime=now)["PublicKeyList"]
    assert keys, "ListPublicKeys returned no digest-signing key for the last 30 days"

    for key in keys:
        der = key["Value"]
        parsed = load_der_public_key(der)
        assert isinstance(parsed, rsa.RSAPublicKey), (
            f"public key Value is a {type(parsed).__name__}, not an RSA public key"
        )
        pkcs1 = parsed.public_bytes(Encoding.DER, PublicFormat.PKCS1)
        assert der == pkcs1, (
            f"public key Value ({len(der)} bytes) is not the PKCS#1 DER encoding of its key "
            f"({len(pkcs1)} bytes)"
        )
        expected = hashlib.md5(der).hexdigest()
        assert key["Fingerprint"] == expected, (
            f"Fingerprint {key['Fingerprint']!r} is not the MD5 of the key bytes, {expected!r}"
        )
        assert key["ValidityStartTime"] < key["ValidityEndTime"], (
            f"validity window runs backwards: {key['ValidityStartTime']!r} to "
            f"{key['ValidityEndTime']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
