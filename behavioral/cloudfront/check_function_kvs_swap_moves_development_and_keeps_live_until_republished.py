"""function-kvs-swap-moves-development-and-keeps-live-until-republished."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-kvs-swap-moves-development-and-keeps-live-until-republished"
GROUP = "functions"
SERVICES = ["cloudfront"]

_CODE = b"""import cf from 'cloudfront';
async function handler(event) {
    return event.request;
}
"""

#: A key value store provisions asynchronously; the reads poll until it is READY.
_READY_DEADLINE_S = 240


def _store_ready(cf, name: str) -> dict:
    """Poll DescribeKeyValueStore until the store is READY; return the response."""
    deadline = time.monotonic() + _READY_DEADLINE_S
    while True:
        got = cf.describe_key_value_store(Name=name)
        status = got["KeyValueStore"]["Status"]
        if status == "READY":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"key value store not READY in {_READY_DEADLINE_S}s: {status!r}")
        time.sleep(2)


def _new_store(ctx, cf) -> str:
    name = ctx.unique_name("sim2real-kvs-")
    cf.create_key_value_store(Name=name, Comment="sim2real association swap")
    ctx.on_cleanup(lambda n=name: _delete_store(cf, n))
    return _store_ready(cf, name)["KeyValueStore"]["ARN"]


def _delete_store(cf, name: str) -> None:
    try:
        etag = cf.describe_key_value_store(Name=name)["ETag"]
        cf.delete_key_value_store(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


def _delete_function(cf, name: str) -> None:
    try:
        etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _config(arn: str) -> dict:
    return {
        "Comment": "sim2real association swap",
        "Runtime": "cloudfront-js-2.0",
        "KeyValueStoreAssociations": {"Quantity": 1, "Items": [{"KeyValueStoreARN": arn}]},
    }


def _associated(summary: dict) -> list:
    assoc = summary["FunctionConfig"].get("KeyValueStoreAssociations") or {}
    return [item["KeyValueStoreARN"] for item in assoc.get("Items", [])]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateFunction naming a different key value store moves the DEVELOPMENT association to it,
    while the LIVE stage keeps the store it was published with until the function is republished.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-associate.html
    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/update-function.html
    """
    cf = ctx.client("cloudfront")
    first = _new_store(ctx, cf)
    second = _new_store(ctx, cf)
    assert first != second, "two stores share one ARN"

    name = ctx.unique_name("sim2real-fn-")
    created = cf.create_function(Name=name, FunctionConfig=_config(first), FunctionCode=_CODE)
    ctx.on_cleanup(lambda: _delete_function(cf, name))
    assert _associated(created["FunctionSummary"]) == [first], (
        f"created function associates {_associated(created['FunctionSummary'])!r}"
    )
    cf.publish_function(Name=name, IfMatch=created["ETag"])

    dev_etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
    updated = cf.update_function(
        Name=name, IfMatch=dev_etag, FunctionConfig=_config(second), FunctionCode=_CODE
    )
    assert updated["ETag"] != dev_etag, "UpdateFunction kept the ETag it was handed"
    summary = updated["FunctionSummary"]
    assert summary["FunctionMetadata"]["Stage"] == "DEVELOPMENT", f"stage {summary!r}"

    dev = cf.describe_function(Name=name, Stage="DEVELOPMENT")["FunctionSummary"]
    assert _associated(dev) == [second], (
        f"DEVELOPMENT associates {_associated(dev)!r}, expected only the second store"
    )
    live = cf.describe_function(Name=name, Stage="LIVE")["FunctionSummary"]
    assert _associated(live) == [first], (
        f"LIVE associates {_associated(live)!r} before republishing, expected the first store"
    )

    cf.publish_function(Name=name, IfMatch=updated["ETag"])
    live = cf.describe_function(Name=name, Stage="LIVE")["FunctionSummary"]
    assert _associated(live) == [second], (
        f"LIVE associates {_associated(live)!r} after republishing, expected the second store"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
