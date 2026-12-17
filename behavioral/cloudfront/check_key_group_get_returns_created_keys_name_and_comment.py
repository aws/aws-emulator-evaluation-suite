"""key-group-get-returns-created-keys-name-and-comment."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "key-group-get-returns-created-keys-name-and-comment"
GROUP = "representation"
SERVICES = ["cloudfront"]

_PUBLIC_KEY_ID_RE = r"K[A-Z0-9]{8,32}"


def _pem() -> str:
    """A fresh 2048-bit RSA public key in PEM form."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def _drop_public_key(cf, key_id):
    try:
        etag = cf.get_public_key(Id=key_id)["ETag"]
        cf.delete_public_key(Id=key_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchPublicKey":
            raise


def _drop_key_group(cf, group_id):
    try:
        etag = cf.get_key_group(Id=group_id)["ETag"]
        cf.delete_key_group(Id=group_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchResource":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetKeyGroup and GetKeyGroupConfig return the Name, Comment and public key ids CreateKeyGroup
    set, and each listed key is a public key that GetPublicKey still serves with the uploaded PEM.
    """
    cf = ctx.client("cloudfront")
    pems = {}
    for label in ("first", "second"):
        key_name = ctx.unique_name(f"sim2real-kg{label[0]}-")
        pem = _pem()
        made = cf.create_public_key(
            PublicKeyConfig={
                "CallerReference": key_name,
                "Name": key_name,
                "EncodedKey": pem,
                "Comment": f"{label} signer",
            }
        )
        key_id = made["PublicKey"]["Id"]
        ctx.on_cleanup(lambda k=key_id: _drop_public_key(cf, k))
        assert re.fullmatch(_PUBLIC_KEY_ID_RE, key_id), f"CreatePublicKey returned Id {key_id!r}"
        pems[key_id] = pem
    assert len(pems) == 2, f"two creates returned the ids {sorted(pems)!r}"

    group_name = ctx.unique_name("sim2real-kgrp-")
    comment = f"signers for {group_name}"
    config = {"Name": group_name, "Comment": comment, "Items": sorted(pems)}
    made = cf.create_key_group(KeyGroupConfig=config)
    group_id = made["KeyGroup"]["Id"]
    ctx.on_cleanup(lambda g=group_id: _drop_key_group(cf, g))
    assert re.fullmatch(r"[0-9a-f-]{36}", group_id), f"CreateKeyGroup returned Id {group_id!r}"

    got = cf.get_key_group(Id=group_id)["KeyGroup"]
    read = got["KeyGroupConfig"]
    assert got["Id"] == group_id, f"GetKeyGroup returned Id {got['Id']!r}, created {group_id!r}"
    assert read["Name"] == group_name, f"GetKeyGroup returned Name {read['Name']!r}, sent {group_name!r}"
    assert read.get("Comment") == comment, f"GetKeyGroup returned Comment {read.get('Comment')!r}"
    assert sorted(read["Items"]) == sorted(pems), (
        f"GetKeyGroup returned keys {sorted(read['Items'])!r}, sent {sorted(pems)!r}"
    )

    only_config = cf.get_key_group_config(Id=group_id)["KeyGroupConfig"]
    assert (only_config["Name"], only_config.get("Comment"), sorted(only_config["Items"])) == (
        group_name,
        comment,
        sorted(pems),
    ), f"GetKeyGroupConfig returned {only_config!r}"

    for key_id, pem in pems.items():
        served = cf.get_public_key(Id=key_id)["PublicKey"]["PublicKeyConfig"]["EncodedKey"]
        assert served.strip() == pem.strip(), "GetPublicKey for a grouped key served a different PEM"

    found = None
    marker = None
    while found is None:
        page = cf.list_key_groups(**({"Marker": marker} if marker else {}))["KeyGroupList"]
        for item in page.get("Items", []):
            if item["KeyGroup"]["Id"] == group_id:
                found = item["KeyGroup"]["KeyGroupConfig"]
        marker = page.get("NextMarker")
        if not marker:
            break
    assert found is not None, "ListKeyGroups did not list the created key group"
    assert (found["Name"], sorted(found["Items"])) == (group_name, sorted(pems)), (
        f"ListKeyGroups returned {found!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
