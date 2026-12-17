"""function-describe-returns-created-config-and-code."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-describe-returns-created-config-and-code"
GROUP = "representation"
SERVICES = ["cloudfront"]

_READY_WAIT_S = 120.0

_CODE = b"""async function handler(event) {
    var request = event.request;
    request.headers['x-viewer-tier'] = {value: 'standard'};
    return request;
}
"""


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_ready(cf, name):
    deadline = time.monotonic() + _READY_WAIT_S
    while True:
        got = cf.describe_key_value_store(Name=name)
        if got["KeyValueStore"]["Status"] == "READY":
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"store {name!r} not READY after {_READY_WAIT_S}s: {got['KeyValueStore']!r}")
        time.sleep(2)


def _drop_store(cf, name):
    try:
        etag = cf.describe_key_value_store(Name=name)["ETag"]
        cf.delete_key_value_store(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


def _drop_function(cf, name):
    try:
        etag = cf.describe_function(Name=name)["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _config_of(summary):
    cfg = summary["FunctionConfig"]
    assoc = cfg.get("KeyValueStoreAssociations") or {}
    return (
        cfg.get("Comment"),
        cfg.get("Runtime"),
        assoc.get("Quantity"),
        [a["KeyValueStoreARN"] for a in assoc.get("Items", [])],
    )


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """DescribeFunction returns the Comment, Runtime and key value store association the create set,
    GetFunction returns the code byte for byte, and the LIVE stage exists only after PublishFunction.
    """
    cf = ctx.client("cloudfront")
    store_name = ctx.unique_name("sim2real-fnkvs-")
    fn_name = ctx.unique_name("sim2real-fncfg-")

    cf.create_key_value_store(Name=store_name, Comment="association target")
    ctx.on_cleanup(lambda n=store_name: _drop_store(cf, n))
    store_arn = _until_ready(cf, store_name)["KeyValueStore"]["ARN"]

    comment = f"tier header for {fn_name}"
    config = {
        "Comment": comment,
        "Runtime": "cloudfront-js-2.0",
        "KeyValueStoreAssociations": {"Quantity": 1, "Items": [{"KeyValueStoreARN": store_arn}]},
    }
    made = cf.create_function(Name=fn_name, FunctionConfig=config, FunctionCode=_CODE)
    ctx.on_cleanup(lambda n=fn_name: _drop_function(cf, n))
    summary = made["FunctionSummary"]
    fn_arn = summary["FunctionMetadata"]["FunctionARN"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudfront::{ctx.account}:function/{re.escape(fn_name)}", fn_arn
    ), f"create returned FunctionARN {fn_arn!r}"
    sent = (comment, "cloudfront-js-2.0", 1, [store_arn])

    dev = cf.describe_function(Name=fn_name)
    dev_summary = dev["FunctionSummary"]
    assert dev_summary["Name"] == fn_name, f"describe returned Name {dev_summary['Name']!r}"
    assert _config_of(dev_summary) == sent, (
        f"describe returned config {_config_of(dev_summary)!r}, create sent {sent!r}"
    )
    meta = dev_summary["FunctionMetadata"]
    assert (meta["Stage"], meta["FunctionARN"]) == ("DEVELOPMENT", fn_arn), (
        f"describe returned stage {meta['Stage']!r} and ARN {meta['FunctionARN']!r}"
    )
    assert dev_summary["Status"] == "UNPUBLISHED", f"new function has Status {dev_summary['Status']!r}"

    code = cf.get_function(Name=fn_name, Stage="DEVELOPMENT")["FunctionCode"].read()
    assert code == _CODE, f"GetFunction returned {len(code)} bytes differing from the {len(_CODE)} sent"

    live_code, live_msg = _refusal(lambda: cf.describe_function(Name=fn_name, Stage="LIVE"))
    assert (live_code, live_msg) == ("NoSuchFunctionExists", "The specified function does not exist."), (
        f"the LIVE stage of an unpublished function was answered with {live_code!r}: {live_msg!r}"
    )

    cf.publish_function(Name=fn_name, IfMatch=dev["ETag"])
    live = cf.describe_function(Name=fn_name, Stage="LIVE")["FunctionSummary"]
    assert live["FunctionMetadata"]["Stage"] == "LIVE", f"LIVE read has stage {live['FunctionMetadata']!r}"
    assert _config_of(live) == sent, f"LIVE stage config {_config_of(live)!r}, create sent {sent!r}"
    live_bytes = cf.get_function(Name=fn_name, Stage="LIVE")["FunctionCode"].read()
    assert live_bytes == _CODE, f"LIVE code is {len(live_bytes)} bytes differing from the {len(_CODE)} sent"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
