"""delete-key-group-pre-update-etag-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "delete-key-group-pre-update-etag-rejected"
GROUP = "key-groups"
SERVICES = ["cloudfront"]

#: CloudFront public key ids are K followed by uppercase alphanumerics; key group ids are UUIDs.
_PUBLIC_KEY_ID_RE = r"K[A-Z0-9]{8,}"
_KEY_GROUP_ID_RE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _pem() -> str:
    """A fresh 2048-bit RSA public key in PEM form."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_public_key(cf, key_id: str) -> None:
    try:
        etag = cf.get_public_key(Id=key_id)["ETag"]
        cf.delete_public_key(Id=key_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchPublicKey":
            raise


def _drop_key_group(cf, group_id: str) -> None:
    try:
        etag = cf.get_key_group(Id=group_id)["ETag"]
        cf.delete_key_group(Id=group_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchResource":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After UpdateKeyGroup, DeleteKeyGroup with the ETag CreateKeyGroup returned is refused with
    PreconditionFailed and the group survives; the ETag GetKeyGroup now reports deletes it.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_DeleteKeyGroup.html
    """
    cf = ctx.client("cloudfront")
    key_name = ctx.unique_name("sim2real-kgdel-pk-")
    key = cf.create_public_key(PublicKeyConfig={
        "CallerReference": key_name, "Name": key_name, "EncodedKey": _pem(),
        "Comment": "signing key for a key group delete",
    })
    key_id = key["PublicKey"]["Id"]
    ctx.on_cleanup(lambda k=key_id: _drop_public_key(cf, k))
    assert re.fullmatch(_PUBLIC_KEY_ID_RE, key_id), (
        f"CreatePublicKey returned an Id of {len(key_id)} chars not shaped K<uppercase alnum>"
    )

    group_name = ctx.unique_name("sim2real-kgdel-")
    created = cf.create_key_group(KeyGroupConfig={
        "Name": group_name, "Items": [key_id], "Comment": "before",
    })
    group_id = created["KeyGroup"]["Id"]
    ctx.on_cleanup(lambda g=group_id: _drop_key_group(cf, g))
    assert re.fullmatch(_KEY_GROUP_ID_RE, group_id), (
        f"CreateKeyGroup returned an Id of {len(group_id)} chars that is not a lowercase UUID"
    )
    create_etag = created["ETag"]

    updated = cf.update_key_group(Id=group_id, IfMatch=create_etag, KeyGroupConfig={
        "Name": group_name, "Items": [key_id], "Comment": "after",
    })
    assert updated["ETag"] != create_etag, (
        f"UpdateKeyGroup kept the version {create_etag!r} instead of issuing a new ETag"
    )

    got = _refusal(lambda: cf.delete_key_group(Id=group_id, IfMatch=create_etag))
    assert got == (
        "PreconditionFailed",
        "The request failed because it didn't meet the preconditions for this operation.",
    ), f"DeleteKeyGroup with the pre-update ETag answered {got!r}"

    current = cf.get_key_group(Id=group_id)
    assert current["KeyGroup"]["KeyGroupConfig"]["Comment"] == "after", (
        f"the refused delete left the group reading {current['KeyGroup']['KeyGroupConfig']!r}"
    )
    assert current["ETag"] == updated["ETag"], (
        f"GetKeyGroup reports ETag {current['ETag']!r}, UpdateKeyGroup issued {updated['ETag']!r}"
    )
    config_etag = cf.get_key_group_config(Id=group_id)["ETag"]
    assert config_etag == current["ETag"], (
        f"GetKeyGroupConfig reports ETag {config_etag!r}, GetKeyGroup {current['ETag']!r}"
    )

    cf.delete_key_group(Id=group_id, IfMatch=current["ETag"])
    gone = _refusal(lambda: cf.get_key_group(Id=group_id))
    assert gone == ("NoSuchResource", "The specified key group does not exist."), (
        f"GetKeyGroup after the delete answered {gone!r}"
    )
    dead = _refusal(lambda: cf.update_key_group(
        Id=group_id, IfMatch=current["ETag"],
        KeyGroupConfig={"Name": group_name, "Items": [key_id], "Comment": "after delete"},
    ))
    assert dead == ("NoSuchResource", "The specified key group does not exist."), (
        f"UpdateKeyGroup on the deleted group answered {dead!r}"
    )

    # With the group gone the public key is no longer referenced, so it deletes at once.
    cf.delete_public_key(Id=key_id, IfMatch=cf.get_public_key(Id=key_id)["ETag"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
