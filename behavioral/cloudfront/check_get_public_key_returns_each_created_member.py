"""get-public-key-returns-each-created-member."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "get-public-key-returns-each-created-member"
GROUP = "representation"
SERVICES = ["cloudfront"]


def _fresh_pem() -> str:
    """A new RSA 2048 public key in PEM, so no recording can carry the expected bytes."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def _remove(cf, key_id: str) -> None:
    try:
        etag = cf.get_public_key(Id=key_id)["ETag"]
        cf.delete_public_key(Id=key_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchPublicKey":
            raise


def _listed(cf, key_id: str):
    """The ListPublicKeys summary for ``key_id``, walking every page; None when absent."""
    kwargs = {"MaxItems": "100"}
    while True:
        page = cf.list_public_keys(**kwargs)["PublicKeyList"]
        for item in page.get("Items") or []:
            if item["Id"] == key_id:
                return item
        marker = page.get("NextMarker")
        if not marker:
            return None
        kwargs["Marker"] = marker


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetPublicKey, GetPublicKeyConfig and the ListPublicKeys summary return the CallerReference,
    Name, EncodedKey and Comment that CreatePublicKey set, and one Id and CreatedTime.
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-pk-members")
    config = {
        "CallerReference": f"{name}-ref",
        "Name": name,
        "EncodedKey": _fresh_pem(),
        "Comment": f"round trip of {name}",
    }
    created = cf.create_public_key(PublicKeyConfig=config)["PublicKey"]
    key_id = created["Id"]
    ctx.on_cleanup(lambda kid=key_id: _remove(cf, kid))
    assert re.fullmatch(r"K[A-Z0-9]{8,}", key_id), f"public key Id is not K<uppercase alphanumerics> (length {len(key_id)})"

    got = cf.get_public_key(Id=key_id)
    whole = got["PublicKey"]
    only_config = cf.get_public_key_config(Id=key_id)
    for member, sent in config.items():
        assert whole["PublicKeyConfig"].get(member) == sent, (
            f"GetPublicKey {member}: sent {sent!r}, got {whole['PublicKeyConfig'].get(member)!r}"
        )
        assert only_config["PublicKeyConfig"].get(member) == sent, (
            f"GetPublicKeyConfig {member}: sent {sent!r}, got {only_config['PublicKeyConfig'].get(member)!r}"
        )
    assert whole["Id"] == key_id, f"GetPublicKey Id {whole['Id']!r} differs from the create's"
    assert whole["CreatedTime"] == created["CreatedTime"], (
        f"CreatedTime: create {created['CreatedTime']!r}, get {whole['CreatedTime']!r}"
    )
    assert got["ETag"] == only_config["ETag"], (
        f"one unchanged key answered two ETags: {got['ETag']!r} vs {only_config['ETag']!r}"
    )

    summary = _listed(cf, key_id)
    assert summary is not None, "the created public key is missing from ListPublicKeys"
    seen = {k: summary.get(k) for k in ("Name", "EncodedKey", "Comment", "CreatedTime")}
    want = {
        "Name": name,
        "EncodedKey": config["EncodedKey"],
        "Comment": config["Comment"],
        "CreatedTime": created["CreatedTime"],
    }
    assert seen == want, f"ListPublicKeys summary {seen!r} differs from the created key {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
