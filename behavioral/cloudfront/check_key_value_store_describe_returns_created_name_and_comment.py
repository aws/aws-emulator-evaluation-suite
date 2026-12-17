"""key-value-store-describe-returns-created-name-and-comment."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-value-store-describe-returns-created-name-and-comment"
GROUP = "representation"
SERVICES = ["cloudfront"]

_READY_WAIT_S = 120.0
_KVS_ID_RE = r"[0-9a-fA-F-]{36}"


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_ready(cf, name):
    """Describe the store until its Status is READY; raise when the wait runs out."""
    deadline = time.monotonic() + _READY_WAIT_S
    while True:
        got = cf.describe_key_value_store(Name=name)
        status = got["KeyValueStore"]["Status"]
        if status == "READY":
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"store {name!r} still {status!r} after {_READY_WAIT_S}s")
        time.sleep(2)


def _drop_store(cf, name):
    """Delete the store with its current ETag; a store already gone is done."""
    try:
        etag = cf.describe_key_value_store(Name=name)["ETag"]
        cf.delete_key_value_store(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """DescribeKeyValueStore returns the Name and Comment the create set, under the create's Id and
    ARN, for a store with a comment and a store without one; a second create of a name is refused.
    """
    cf = ctx.client("cloudfront")
    commented = ctx.unique_name("sim2real-kvsc-")
    plain = ctx.unique_name("sim2real-kvsp-")
    comment = f"store for {commented} with spaces, digits 0123 and punctuation: _-./"

    made = cf.create_key_value_store(Name=commented, Comment=comment)
    ctx.on_cleanup(lambda n=commented: _drop_store(cf, n))
    store = made["KeyValueStore"]
    store_id = store["Id"]
    assert re.fullmatch(_KVS_ID_RE, store_id), f"create returned Id {store_id!r}"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudfront::{ctx.account}:key-value-store/{re.escape(store_id)}",
        store["ARN"],
    ), f"create returned ARN {store['ARN']!r} for Id {store_id!r}"

    bare = cf.create_key_value_store(Name=plain)
    ctx.on_cleanup(lambda n=plain: _drop_store(cf, n))
    bare_id = bare["KeyValueStore"]["Id"]
    assert bare_id != store_id, f"two stores share the Id {store_id!r}"

    read = _until_ready(cf, commented)["KeyValueStore"]
    assert read["Name"] == commented, f"describe returned Name {read['Name']!r}, sent {commented!r}"
    assert read.get("Comment") == comment, (
        f"describe returned Comment {read.get('Comment')!r}, sent {comment!r}"
    )
    assert read["Id"] == store_id, f"describe returned Id {read['Id']!r}, create {store_id!r}"
    assert read["ARN"] == store["ARN"], f"describe returned ARN {read['ARN']!r}, create {store['ARN']!r}"

    read_bare = _until_ready(cf, plain)["KeyValueStore"]
    assert read_bare["Name"] == plain, f"describe returned Name {read_bare['Name']!r}, sent {plain!r}"
    assert read_bare["Id"] == bare_id, f"describe returned Id {read_bare['Id']!r}, create {bare_id!r}"
    assert read_bare.get("Comment", "") == "", (
        f"a store created with no comment describes Comment {read_bare.get('Comment')!r}"
    )

    listed = {}
    marker = None
    while True:
        page = cf.list_key_value_stores(**({"Marker": marker} if marker else {}))
        body = page["KeyValueStoreList"]
        for item in body.get("Items", []):
            if item["Name"] in (commented, plain):
                listed[item["Name"]] = item
        marker = body.get("NextMarker")
        if not marker:
            break
    assert set(listed) == {commented, plain}, f"ListKeyValueStores showed {sorted(listed)!r}"
    assert (listed[commented]["Id"], listed[plain]["Id"]) == (store_id, bare_id), (
        f"ListKeyValueStores returned Ids {listed[commented]['Id']!r} and {listed[plain]['Id']!r}"
    )

    code, msg = _refusal(lambda: cf.create_key_value_store(Name=commented, Comment="second"))
    assert (code, msg) == ("EntityAlreadyExists", ""), (
        f"a second create of {commented!r} was refused with {code!r}: {msg!r}"
    )
    again = cf.describe_key_value_store(Name=commented)["KeyValueStore"]
    assert (again["Id"], again.get("Comment")) == (store_id, comment), (
        f"after the refused create the store reads Id {again['Id']!r}, Comment {again.get('Comment')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
