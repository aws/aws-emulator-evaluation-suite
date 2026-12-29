"""create-key-group-with-unknown-public-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "create-key-group-with-unknown-public-key-rejected"
GROUP = "key-groups"
SERVICES = ["cloudfront"]

#: Shaped like a CloudFront public key id, and never created by this check.
_UNKNOWN_KEY_ID = "K3NOSUCHKEY7QZ"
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


def _groups_named(cf, name: str) -> list[str]:
    """Ids of every key group called ``name``, following every page."""
    found, marker = [], None
    while True:
        page = cf.list_key_groups(**({"Marker": marker} if marker else {}))["KeyGroupList"]
        found += [i["KeyGroup"]["Id"] for i in page.get("Items", [])
                  if i["KeyGroup"]["KeyGroupConfig"]["Name"] == name]
        marker = page.get("NextMarker")
        if not marker:
            return found


def _drop_public_key(cf, key_id: str) -> None:
    try:
        etag = cf.get_public_key(Id=key_id)["ETag"]
        cf.delete_public_key(Id=key_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchPublicKey":
            raise


def _drop_groups_named(cf, name: str) -> None:
    for group_id in _groups_named(cf, name):
        try:
            etag = cf.get_key_group(Id=group_id)["ETag"]
            cf.delete_key_group(Id=group_id, IfMatch=etag)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchResource":
                raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateKeyGroup listing a public key id that does not exist is refused and creates no group;
    the same name with only the check's own public key then creates it, and it deletes.
    """
    cf = ctx.client("cloudfront")
    key_name = ctx.unique_name("sim2real-kgunk-pk-")
    key = cf.create_public_key(PublicKeyConfig={
        "CallerReference": key_name, "Name": key_name, "EncodedKey": _pem(),
        "Comment": "the one real member of the key group",
    })
    key_id = key["PublicKey"]["Id"]
    ctx.on_cleanup(lambda k=key_id: _drop_public_key(cf, k))
    assert re.fullmatch(_PUBLIC_KEY_ID_RE, key_id) and key_id != _UNKNOWN_KEY_ID, (
        f"CreatePublicKey returned an Id of {len(key_id)} chars not shaped K<uppercase alnum>,"
        " or equal to the id the refused request names"
    )

    group_name = ctx.unique_name("sim2real-kgunk-")
    # Registered before the refused create, so an unexpected success does not leak the group.
    ctx.on_cleanup(lambda n=group_name: _drop_groups_named(cf, n))

    got = _refusal(lambda: cf.create_key_group(KeyGroupConfig={
        "Name": group_name, "Items": [key_id, _UNKNOWN_KEY_ID],
    }))
    assert got == (
        "InvalidArgument", "The specified CloudFront public key does not exist in key group.",
    ), (
        f"CreateKeyGroup naming a public key that does not exist answered {got!r}"
    )
    assert _groups_named(cf, group_name) == [], (
        f"the refused CreateKeyGroup still left a key group called {group_name!r}"
    )

    created = cf.create_key_group(KeyGroupConfig={"Name": group_name, "Items": [key_id]})
    group_id = created["KeyGroup"]["Id"]
    assert re.fullmatch(_KEY_GROUP_ID_RE, group_id), (
        f"CreateKeyGroup returned an Id of {len(group_id)} chars that is not a lowercase UUID"
    )
    read = cf.get_key_group(Id=group_id)["KeyGroup"]["KeyGroupConfig"]
    assert (read["Name"], read["Items"]) == (group_name, [key_id]), (
        f"the key group created with the real key reads back as {read!r}"
    )
    listed = _groups_named(cf, group_name)
    for _ in range(10):  # a new group may take a moment to reach the list
        if listed:
            break
        time.sleep(2)
        listed = _groups_named(cf, group_name)
    assert listed == [group_id], (
        f"ListKeyGroups lists {len(listed)} group(s) named {group_name!r}, expected only the new one"
    )

    cf.delete_key_group(Id=group_id, IfMatch=cf.get_key_group(Id=group_id)["ETag"])
    gone = _refusal(lambda: cf.get_key_group(Id=group_id))
    assert gone == ("NoSuchResource", "The specified key group does not exist."), (
        f"GetKeyGroup after deleting the group answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
