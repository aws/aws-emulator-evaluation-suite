"""function-kvs-swap-to-missing-store-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-kvs-swap-to-missing-store-rejected"
GROUP = "functions"
SERVICES = ["cloudfront"]

_SOURCE = b"""async function handler(event) {
    return event.request;
}
"""

#: A store id of valid form that no CreateKeyValueStore ever returns to this check.
_ABSENT_STORE_ID = "00000000-0000-4000-8000-000000000000"

_READY_WAIT_S = 240


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _ready_arn(cf, name: str) -> str:
    deadline = time.monotonic() + _READY_WAIT_S
    while True:
        store = cf.describe_key_value_store(Name=name)["KeyValueStore"]
        if store["Status"] == "READY":
            return store["ARN"]
        if time.monotonic() > deadline:
            raise AssertionError(f"store still {store['Status']!r} after {_READY_WAIT_S}s")
        time.sleep(2)


def _remove_store(cf, name: str) -> None:
    try:
        cf.delete_key_value_store(Name=name, IfMatch=cf.describe_key_value_store(Name=name)["ETag"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


def _remove_function(cf, name: str) -> None:
    try:
        etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _fn_config(arn: str) -> dict:
    return {
        "Comment": "sim2real missing store",
        "Runtime": "cloudfront-js-2.0",
        "KeyValueStoreAssociations": {"Quantity": 1, "Items": [{"KeyValueStoreARN": arn}]},
    }


def _stores_of(summary: dict) -> list:
    assoc = summary["FunctionConfig"].get("KeyValueStoreAssociations") or {}
    return [i["KeyValueStoreARN"] for i in assoc.get("Items", [])]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateFunction naming a well-formed key value store ARN that does not exist is refused,
    the function keeps its store and ETag, and the same update naming a real store succeeds.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-associate.html
    """
    cf = ctx.client("cloudfront")
    stores = []
    for _ in range(2):
        store_name = ctx.unique_name("sim2real-kvs-")
        cf.create_key_value_store(Name=store_name, Comment="sim2real missing store")
        ctx.on_cleanup(lambda n=store_name: _remove_store(cf, n))
        stores.append(_ready_arn(cf, store_name))
    kept, target = stores

    fn = ctx.unique_name("sim2real-fn-")
    made = cf.create_function(Name=fn, FunctionConfig=_fn_config(kept), FunctionCode=_SOURCE)
    ctx.on_cleanup(lambda: _remove_function(cf, fn))
    etag = made["ETag"]

    absent = f"arn:aws:cloudfront::{ctx.account}:key-value-store/{_ABSENT_STORE_ID}"
    got = _refusal(lambda: cf.update_function(
        Name=fn, IfMatch=etag, FunctionConfig=_fn_config(absent), FunctionCode=_SOURCE
    ))
    assert got == (
        "InvalidArgument",
        f"The parameter KeyValueStoreAssociationArn is invalid; {absent} was not found.",
    ), f"missing store answered {got!r}"

    after = cf.describe_function(Name=fn, Stage="DEVELOPMENT")
    assert after["ETag"] == etag, "the refused update changed the function's ETag"
    assert _stores_of(after["FunctionSummary"]) == [kept], (
        f"the refused update left associations {_stores_of(after['FunctionSummary'])!r}"
    )

    swapped = cf.update_function(
        Name=fn, IfMatch=etag, FunctionConfig=_fn_config(target), FunctionCode=_SOURCE
    )
    again = cf.describe_function(Name=fn, Stage="DEVELOPMENT")
    assert again["ETag"] == swapped["ETag"], "DescribeFunction ETag differs from the update's"
    assert _stores_of(again["FunctionSummary"]) == [target], (
        f"the control update left associations {_stores_of(again['FunctionSummary'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
