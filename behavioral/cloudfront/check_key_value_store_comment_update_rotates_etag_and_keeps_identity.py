"""key-value-store-comment-update-rotates-etag-and-keeps-identity."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-value-store-comment-update-rotates-etag-and-keeps-identity"
GROUP = "key-value-store"
SERVICES = ["cloudfront"]

_READY_DEADLINE_S = 240.0
_UUID_RE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until_ready(ctx, cf, name: str) -> dict:
    """DescribeKeyValueStore once the store reads READY."""
    left = ctx.time_left()
    cap = _READY_DEADLINE_S if left is None else max(5.0, min(_READY_DEADLINE_S, left - 60))
    deadline = time.monotonic() + cap
    while True:
        described = cf.describe_key_value_store(Name=name)
        if described["KeyValueStore"]["Status"] == "READY":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(
                f"store still {described['KeyValueStore']['Status']!r} after {cap:.0f}s"
            )
        time.sleep(2)


def _listed(cf, name: str) -> dict | None:
    """The ListKeyValueStores entry named ``name``, following every page."""
    marker = None
    while True:
        page = cf.list_key_value_stores(**({"Marker": marker} if marker else {}))
        stores = page["KeyValueStoreList"]
        for item in stores.get("Items", []):
            if item["Name"] == name:
                return item
        marker = stores.get("NextMarker")
        if not marker:
            return None


def _drop_store(cf, name: str) -> None:
    try:
        etag = cf.describe_key_value_store(Name=name)["ETag"]
        cf.delete_key_value_store(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateKeyValueStore issues a new ETag and keeps the store's Id and ARN, ListKeyValueStores
    agrees with the describe, and DeleteKeyValueStore then refuses the superseded ETag.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-kvp.html
    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_UpdateKeyValueStore.html
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-kvsupd-")
    created = cf.create_key_value_store(Name=name, Comment="first comment")
    ctx.on_cleanup(lambda n=name: _drop_store(cf, n))
    store_id = created["KeyValueStore"]["Id"]
    store_arn = created["KeyValueStore"]["ARN"]
    assert re.fullmatch(_UUID_RE, store_id), (
        f"CreateKeyValueStore returned an Id of {len(store_id)} chars that is not a UUID"
    )
    assert re.fullmatch(
        rf"arn:[^:]+:cloudfront::{ctx.account}:key-value-store/{re.escape(store_id)}", store_arn
    ), "CreateKeyValueStore returned an ARN that is not this account's key-value-store/<Id>"

    before = _until_ready(ctx, cf, name)
    first = before["KeyValueStore"]
    assert (first["Id"], first["ARN"]) == (store_id, store_arn), (
        f"DescribeKeyValueStore names Id {first['Id']!r} ARN {first['ARN']!r}, "
        f"CreateKeyValueStore returned Id {store_id!r} ARN {store_arn!r}"
    )

    updated = cf.update_key_value_store(Name=name, IfMatch=before["ETag"], Comment="second comment")
    assert updated["ETag"] != before["ETag"], (
        f"UpdateKeyValueStore kept the ETag {before['ETag']!r}"
    )

    after = cf.describe_key_value_store(Name=name)
    for _ in range(10):  # a read just after the update may still show the earlier version
        if after["ETag"] == updated["ETag"]:
            break
        time.sleep(2)
        after = cf.describe_key_value_store(Name=name)
    store = after["KeyValueStore"]
    assert after["ETag"] == updated["ETag"], (
        f"DescribeKeyValueStore reports ETag {after['ETag']!r}, the update issued {updated['ETag']!r}"
    )
    assert store["Comment"] == "second comment", f"the store's comment reads {store['Comment']!r}"
    assert (store["Id"], store["ARN"]) == (store_id, store_arn), (
        f"the update changed the store's identity to Id {store['Id']!r} ARN {store['ARN']!r}"
    )

    entry = _listed(cf, name)
    want = (store_id, store_arn, store["LastModifiedTime"])
    for _ in range(10):  # the list may show the update a moment after the describe does
        if entry is not None and (entry["Id"], entry["ARN"], entry["LastModifiedTime"]) == want:
            break
        time.sleep(2)
        entry = _listed(cf, name)
    assert entry is not None, f"ListKeyValueStores does not list the store {name!r}"
    listed = (entry["Id"], entry["ARN"], entry["LastModifiedTime"])
    assert listed == want, (
        f"ListKeyValueStores lists (Id, ARN, LastModifiedTime) {listed!r}, the describe read {want!r}"
    )

    got = _refusal(lambda: cf.delete_key_value_store(Name=name, IfMatch=before["ETag"]))
    assert got == (
        "PreconditionFailed",
        "The request failed because it didn't meet the preconditions in one or more "
        "request-header fields.",
    ), f"DeleteKeyValueStore with the superseded ETag answered {got!r}"
    survivor = cf.describe_key_value_store(Name=name)
    assert survivor["ETag"] == updated["ETag"], (
        f"the refused delete changed the store's ETag to {survivor['ETag']!r}"
    )

    cf.delete_key_value_store(Name=name, IfMatch=survivor["ETag"])
    gone = _refusal(lambda: cf.describe_key_value_store(Name=name))
    assert gone == ("EntityNotFound", "The specified KeyValueStore does not exist."), (
        f"DescribeKeyValueStore after the delete answered {gone!r}"
    )
    dead = _refusal(lambda: cf.update_key_value_store(
        Name=name, IfMatch=survivor["ETag"], Comment="after delete"))
    assert dead == ("EntityNotFound", "The specified KeyValueStore does not exist."), (
        f"UpdateKeyValueStore on the deleted store answered {dead!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
