"""update-function-kvs-association-opens-the-store-to-the-function."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-kvs-association-opens-the-store-to-the-function"
GROUP = "key-value-store"
SERVICES = ["cloudfront"]

_LOOKUP_HEADER = "x-store-lookup"

#: Looks up a key in the associated store and reports the answer, or the error, on a header.
_CODE = """import cf from 'cloudfront';

async function handler(event) {
    const request = event.request;
    try {
        const store = cf.kvs();
        const found = await store.exists('banner-text');
        request.headers['%s'] = { value: 'exists:' + found };
    } catch (e) {
        request.headers['%s'] = { value: 'error:' + e.name + '|' + e.message };
    }
    return request;
}
""" % (_LOOKUP_HEADER, _LOOKUP_HEADER)

#: What cf.kvs() throws inside a function that has no key value store associated.
_UNCONFIGURED = 'error:InternalError|"cloudfront.kvs" module is not configured'

_EVENT = json.dumps({
    "version": "1.0",
    "context": {"eventType": "viewer-request"},
    "viewer": {"ip": "198.51.100.31"},
    "request": {"method": "GET", "uri": "/home", "querystring": {}, "headers": {}, "cookies": {}},
}).encode()


def _gone_ok(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _store_ready(cf, name: str, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        store = cf.describe_key_value_store(Name=name)
        if store["KeyValueStore"]["Status"] == "READY":
            return store
        if time.monotonic() > deadline:
            raise AssertionError(
                f"store stayed {store['KeyValueStore']['Status']!r} for {budget_s}s, never READY"
            )
        time.sleep(2)


def _lookup(cf, name: str, etag: str) -> str:
    result = cf.test_function(Name=name, IfMatch=etag, Stage="DEVELOPMENT",
                              EventObject=_EVENT)["TestResult"]
    assert result.get("FunctionErrorMessage", "") == "", (
        f"the lookup function failed outright: {result.get('FunctionErrorMessage')!r}"
    )
    header = json.loads(result["FunctionOutput"])["request"]["headers"].get(_LOOKUP_HEADER)
    assert isinstance(header, dict), f"the function set no {_LOOKUP_HEADER} header: {header!r}"
    return header["value"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateFunction with KeyValueStoreAssociations attaches the store: the function can then read
    it under TestFunction, and the store refuses deletion as in use while a never-associated store
    deletes.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-associate.html
    """
    cf = ctx.client("cloudfront")
    store_name = ctx.unique_name("sim2real-kvsassoc-")
    created_store = cf.create_key_value_store(
        Name=store_name, Comment="association target",
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    ctx.on_cleanup(_gone_ok(
        lambda: cf.delete_key_value_store(
            Name=store_name, IfMatch=cf.describe_key_value_store(Name=store_name)["ETag"]),
        "EntityNotFound",
    ))
    store_arn = created_store["KeyValueStore"]["ARN"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:cloudfront::{ctx.account}:key-value-store/[0-9a-f-]{{36}}",
                        store_arn), f"store ARN has an unexpected form: {store_arn!r}"
    _store_ready(cf, store_name)

    fn_name = ctx.unique_name("sim2real-kvsassoc-fn-")
    config = {"Comment": "reads a key value store", "Runtime": "cloudfront-js-2.0"}
    first = cf.create_function(
        Name=fn_name, FunctionConfig=config, FunctionCode=_CODE.encode(),
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    ctx.on_cleanup(_gone_ok(
        lambda: cf.delete_function(Name=fn_name, IfMatch=cf.describe_function(Name=fn_name)["ETag"]),
        "NoSuchFunctionExists",
    ))
    unbound = _lookup(cf, fn_name, first["ETag"])
    assert unbound == _UNCONFIGURED, (
        f"with no store associated the lookup answered {unbound!r}, expected {_UNCONFIGURED!r}"
    )

    bound_config = dict(config, KeyValueStoreAssociations={
        "Quantity": 1, "Items": [{"KeyValueStoreARN": store_arn}]})
    updated = cf.update_function(Name=fn_name, IfMatch=first["ETag"], FunctionConfig=bound_config,
                                 FunctionCode=_CODE.encode())
    assert updated["ETag"] != first["ETag"], "UpdateFunction left the function's ETag unchanged"
    meta = updated["FunctionSummary"]
    assert (meta["FunctionMetadata"]["Stage"], meta["Status"]) == ("DEVELOPMENT", "UNPUBLISHED"), (
        f"after the update the function is {meta['FunctionMetadata']['Stage']!r}/{meta['Status']!r}"
    )

    described = cf.describe_function(Name=fn_name)
    assoc = described["FunctionSummary"]["FunctionConfig"].get("KeyValueStoreAssociations")
    assert assoc == {"Quantity": 1, "Items": [{"KeyValueStoreARN": store_arn}]}, (
        f"DescribeFunction reports associations {assoc!r}, expected only the created store"
    )

    bound = _lookup(cf, fn_name, described["ETag"])
    assert bound == "exists:false", (
        f"with the empty store associated the lookup answered {bound!r}, expected 'exists:false'"
    )

    store_etag = cf.describe_key_value_store(Name=store_name)["ETag"]
    code, message = _refusal(lambda: cf.delete_key_value_store(Name=store_name, IfMatch=store_etag))
    assert (code, message) == (
        "CannotDeleteEntityWhileInUse",
        f"Cannot delete KeyValueStore {store_name} because it is associated with a function",
    ), f"deleting the newly associated store answered {code!r}: {message!r}"
    kept = cf.describe_key_value_store(Name=store_name)["KeyValueStore"]
    assert kept["ARN"] == store_arn, f"the refused delete changed the store: {kept!r}"

    spare_name = ctx.unique_name("sim2real-kvsassoc-free-")
    cf.create_key_value_store(Name=spare_name, Comment="never associated",
                              Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(_gone_ok(
        lambda: cf.delete_key_value_store(
            Name=spare_name, IfMatch=cf.describe_key_value_store(Name=spare_name)["ETag"]),
        "EntityNotFound",
    ))
    spare_etag = _store_ready(cf, spare_name)["ETag"]
    cf.delete_key_value_store(Name=spare_name, IfMatch=spare_etag)
    gone = _refusal(lambda: cf.describe_key_value_store(Name=spare_name))
    assert gone == ("EntityNotFound", "The specified KeyValueStore does not exist."), (
        f"reading the deleted never-associated store answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
