"""key-group-sixth-public-key-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "key-group-sixth-public-key-rejected"
GROUP = "key-group-limits"
SERVICES = ["cloudfront"]

_PER_GROUP = 5
_KEY_ID_FORM = r"K[A-Z0-9]{10,20}"
_GROUP_ID_FORM = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_TOO_MANY_MSG = "Your request contains more public keys in the Key Group than are allowed."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _create_and_hold(ctx, cf, name: str, items: list[str]) -> dict:
    """Create a key group and register its delete, so a wrongly accepted one is still removed."""
    created = cf.create_key_group(KeyGroupConfig={"Name": name, "Items": items})
    gid = created["KeyGroup"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _delete_key_group(cf, gid), "NoSuchResource"))
    return created


def _pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


def _delete_public_key(cf, key_id: str) -> None:
    cf.delete_public_key(Id=key_id, IfMatch=cf.get_public_key(Id=key_id)["ETag"])


def _delete_key_group(cf, group_id: str) -> None:
    cf.delete_key_group(Id=group_id, IfMatch=cf.get_key_group(Id=group_id)["ETag"])


def _group_names(cf) -> set[str]:
    names: set[str] = set()
    marker = None
    while True:
        kwargs = {"Marker": marker} if marker else {}
        page = cf.list_key_groups(**kwargs)["KeyGroupList"]
        names.update(i["KeyGroup"]["KeyGroupConfig"]["Name"] for i in page.get("Items", []))
        marker = page.get("NextMarker")
        if not marker:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key group holds at most five public keys: five are accepted, and a sixth is refused both
    on create and on update, leaving the stored group unchanged; swapping a key in place still works.
    """
    cf = ctx.client("cloudfront")
    base = ctx.unique_name("sim2real-cf-kg-")
    key_ids: list[str] = []
    for i in range(_PER_GROUP + 1):
        created = cf.create_public_key(PublicKeyConfig={
            "CallerReference": f"{base}-k{i}", "Name": f"{base}-k{i}",
            "EncodedKey": _pem(), "Comment": "sim2real key group limit"})
        key_id = created["PublicKey"]["Id"]
        ctx.on_cleanup(_teardown(lambda k=key_id: _delete_public_key(cf, k), "NoSuchPublicKey"))
        assert re.fullmatch(_KEY_ID_FORM, key_id), f"public key {i} has Id {key_id!r}"
        key_ids.append(key_id)
    five, sixth = key_ids[:_PER_GROUP], key_ids[_PER_GROUP]

    group_name = f"{base}-five"
    group = cf.create_key_group(KeyGroupConfig={"Name": group_name, "Items": five})
    group_id = group["KeyGroup"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _delete_key_group(cf, group_id), "NoSuchResource"))
    assert re.fullmatch(_GROUP_ID_FORM, group_id), f"the key group has Id {group_id!r}"
    stored = cf.get_key_group(Id=group_id)
    assert sorted(stored["KeyGroup"]["KeyGroupConfig"]["Items"]) == sorted(five), (
        f"the five-key group stored {stored['KeyGroup']['KeyGroupConfig']['Items']!r}")
    etag = stored["ETag"]

    over_name = f"{base}-six"
    got = _refusal(lambda: _create_and_hold(ctx, cf, over_name, key_ids))
    assert got == ("TooManyPublicKeysInKeyGroup", _TOO_MANY_MSG), (
        f"a six-key create was refused with {got!r}")
    assert over_name not in _group_names(cf), "the refused six-key group is listed"

    got = _refusal(lambda: cf.update_key_group(
        Id=group_id, IfMatch=etag, KeyGroupConfig={"Name": group_name, "Items": key_ids}))
    assert got == ("TooManyPublicKeysInKeyGroup", _TOO_MANY_MSG), (
        f"growing the group to six keys was refused with {got!r}")
    after = cf.get_key_group(Id=group_id)
    assert after["ETag"] == etag, f"the refused update moved the ETag to {after['ETag']!r}"
    assert sorted(after["KeyGroup"]["KeyGroupConfig"]["Items"]) == sorted(five), (
        f"the refused update changed the keys to {after['KeyGroup']['KeyGroupConfig']['Items']!r}")

    swapped = five[1:] + [sixth]
    cf.update_key_group(Id=group_id, IfMatch=etag,
                        KeyGroupConfig={"Name": group_name, "Items": swapped})
    final: list[str] = []
    for _ in range(10):  # the stored config is read until the swap shows, bounded
        final = cf.get_key_group(Id=group_id)["KeyGroup"]["KeyGroupConfig"]["Items"]
        if sorted(final) == sorted(swapped):
            break
        time.sleep(2)
    assert sorted(final) == sorted(swapped), f"the five-key swap stored {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
