"""function-update-omitting-kvs-association-releases-the-store."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-update-omitting-kvs-association-releases-the-store"
GROUP = "lifecycle"
SERVICES = ["cloudfront"]

_CODE = b"function handler(event) { return event.request; }\n"


def _refused(call) -> tuple[str, str]:
    """(code, message) ``call`` raises; an accepted call raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _until(read, done, what: str, budget_s: float = 240.0):
    """Repeat ``read`` until ``done`` holds on its result; raise naming ``what`` on budget."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _store_gone(cf, name: str) -> bool:
    try:
        cf.describe_key_value_store(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFound":
            return True
        raise
    return False


def _delete_store(cf, name: str) -> None:
    """Delete the key value store at its current ETag and wait until it no longer describes."""
    try:
        etag = cf.describe_key_value_store(Name=name)["ETag"]
        cf.delete_key_value_store(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise
    _until(lambda: _store_gone(cf, name), bool, f"key value store {name} deletion")


def _delete_function(cf, name: str) -> None:
    try:
        etag = cf.describe_function(Name=name)["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _associations(summary: dict) -> list[str]:
    block = summary["FunctionConfig"].get("KeyValueStoreAssociations")
    if block is None:
        return []
    return [item["KeyValueStoreARN"] for item in block.get("Items", [])]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateFunction whose FunctionConfig leaves out KeyValueStoreAssociations removes the
    function's store association: the store, refused deletion while associated, then deletes
    while the function still exists.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/update-function.html
    """
    cf = ctx.client("cloudfront")
    store = ctx.unique_name("sim2real-cfkvs-")
    fn = ctx.unique_name("sim2real-cfkvsfn-")

    made = cf.create_key_value_store(Name=store, Comment="association removal")
    ctx.on_cleanup(lambda: _delete_store(cf, store))
    store_arn = made["KeyValueStore"]["ARN"]
    store_id = made["KeyValueStore"]["Id"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", store_id), (
        f"the new store's Id is {len(store_id)} chars, not a UUID"
    )
    assert re.fullmatch(
        rf"arn:[a-z-]+:cloudfront::{ctx.account}:key-value-store/{store_id}", store_arn
    ), "the new store's ARN does not name this account and the store's Id"
    _until(
        lambda: cf.describe_key_value_store(Name=store)["KeyValueStore"]["Status"],
        lambda status: status == "READY",
        f"key value store {store} reaching READY",
    )

    bound = {
        "Comment": "bound to a store",
        "Runtime": "cloudfront-js-2.0",
        "KeyValueStoreAssociations": {"Quantity": 1, "Items": [{"KeyValueStoreARN": store_arn}]},
    }
    cf.create_function(Name=fn, FunctionConfig=bound, FunctionCode=_CODE)
    ctx.on_cleanup(lambda: _delete_function(cf, fn))
    before = cf.describe_function(Name=fn)
    assert _associations(before["FunctionSummary"]) == [store_arn], (
        f"the new function lists associations {_associations(before['FunctionSummary'])!r}"
    )

    store_etag = cf.describe_key_value_store(Name=store)["ETag"]
    code, message = _refused(lambda: cf.delete_key_value_store(Name=store, IfMatch=store_etag))
    assert code == "CannotDeleteEntityWhileInUse", (
        f"deleting the associated store answered {code!r}: {message!r}"
    )
    assert message.startswith("Cannot delete KeyValueStore ") and message.endswith(
        " because it is associated with a function"
    ), f"deleting the associated store answered the message {message!r}"

    cf.update_function(
        Name=fn,
        IfMatch=before["ETag"],
        FunctionConfig={"Comment": "store left out", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=_CODE,
    )
    after = cf.describe_function(Name=fn)["FunctionSummary"]
    assert after["FunctionConfig"]["Comment"] == "store left out", (
        f"the update did not land; Comment reads {after['FunctionConfig']['Comment']!r}"
    )
    assert _associations(after) == [], f"after the update associations read {_associations(after)!r}"

    cf.delete_key_value_store(
        Name=store, IfMatch=cf.describe_key_value_store(Name=store)["ETag"]
    )
    _until(lambda: _store_gone(cf, store), bool, f"key value store {store} deletion")
    assert cf.describe_function(Name=fn)["FunctionSummary"]["Name"] == fn, (
        "the function vanished along with the store"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
