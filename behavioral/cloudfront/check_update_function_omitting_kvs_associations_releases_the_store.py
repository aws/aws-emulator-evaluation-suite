"""update-function-omitting-kvs-associations-releases-the-store."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-omitting-kvs-associations-releases-the-store"
GROUP = "key-value-store"
SERVICES = ["cloudfront"]

_PROBE_HEADER = "x-kvs-probe"

#: Reads one key; the header carries the answer, or the error the store module raised.
_CODE = """import cf from 'cloudfront';

async function handler(event) {
    const request = event.request;
    let answer;
    try {
        answer = 'present:' + (await cf.kvs().exists('feature-flag'));
    } catch (e) {
        answer = 'raised:' + e.name + '|' + e.message;
    }
    request.headers['%s'] = { value: answer };
    return request;
}
""" % _PROBE_HEADER

_DETACHED = 'raised:InternalError|"cloudfront.kvs" module is not configured'

_VIEWER_REQUEST = json.dumps({
    "version": "1.0",
    "context": {"eventType": "viewer-request"},
    "viewer": {"ip": "192.0.2.77"},
    "request": {"method": "GET", "uri": "/flags", "querystring": {}, "headers": {}, "cookies": {}},
}).encode()

#: Seconds to keep re-sending a delete the store still refuses while the detachment settles.
_RELEASE_BUDGET_S = 50.0


def _undo(fn, missing: str):
    """Teardown that ignores only ``missing`` (the not-found code) and raises any other failure."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return go


def _await_ready(cf, name: str) -> None:
    deadline = time.monotonic() + 180
    status = None
    while time.monotonic() < deadline:
        status = cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"]
        if status == "READY":
            return
        time.sleep(2)
    raise AssertionError(f"key value store never reached READY; last status {status!r}")


def _probe(cf, fn_name: str) -> str:
    etag = cf.describe_function(Name=fn_name)["ETag"]
    result = cf.test_function(Name=fn_name, IfMatch=etag, Stage="DEVELOPMENT",
                              EventObject=_VIEWER_REQUEST)["TestResult"]
    assert result.get("FunctionErrorMessage", "") == "", (
        f"the probe function itself failed: {result.get('FunctionErrorMessage')!r}"
    )
    value = json.loads(result["FunctionOutput"])["request"]["headers"].get(_PROBE_HEADER)
    assert isinstance(value, dict), f"no {_PROBE_HEADER} header came back: {value!r}"
    return value["value"]


def _in_use_refusal(cf, name: str) -> tuple[str, str]:
    """(code, message) AWS answers to deleting the store; a delete that succeeds raises."""
    etag = cf.describe_key_value_store(Name=name)["ETag"]
    try:
        cf.delete_key_value_store(Name=name, IfMatch=etag)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("deleting the store succeeded while a function still had it associated")


def _delete_store_once_free(ctx, cf, name: str) -> None:
    """Delete the store, re-sending while it still answers in use, until a deadline."""
    deadline = time.monotonic() + min(_RELEASE_BUDGET_S, max((ctx.time_left() or 900.0) - 60, 5))
    while True:
        etag = cf.describe_key_value_store(Name=name)["ETag"]
        try:
            cf.delete_key_value_store(Name=name, IfMatch=etag)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "CannotDeleteEntityWhileInUse":
                raise
        if time.monotonic() > deadline:
            raise AssertionError("the detached store still refused deletion as in use")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An UpdateFunction call that omits KeyValueStoreAssociations detaches the function's store:
    the function can no longer read it, and the store, refused deletion as in use while attached,
    becomes deletable.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-associate.html
    """
    cf = ctx.client("cloudfront")
    store = ctx.unique_name("sim2real-kvsdetach-")
    arn = cf.create_key_value_store(
        Name=store, Comment="detach target", Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )["KeyValueStore"]["ARN"]
    ctx.on_cleanup(_undo(
        lambda: cf.delete_key_value_store(Name=store,
                                          IfMatch=cf.describe_key_value_store(Name=store)["ETag"]),
        "EntityNotFound",
    ))
    shape = rf"arn:aws[a-z-]*:cloudfront::{ctx.account}:key-value-store/[0-9a-fA-F-]{{36}}"
    assert re.fullmatch(shape, arn), f"store ARN is not a key-value-store ARN of this account: {arn!r}"
    _await_ready(cf, store)

    fn_name = ctx.unique_name("sim2real-kvsdetach-fn-")
    base = {"Comment": "detaches its store", "Runtime": "cloudfront-js-2.0"}
    created = cf.create_function(
        Name=fn_name,
        FunctionConfig=dict(base, KeyValueStoreAssociations={
            "Quantity": 1, "Items": [{"KeyValueStoreARN": arn}]}),
        FunctionCode=_CODE.encode(),
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    ctx.on_cleanup(_undo(
        lambda: cf.delete_function(Name=fn_name, IfMatch=cf.describe_function(Name=fn_name)["ETag"]),
        "NoSuchFunctionExists",
    ))
    attached = _probe(cf, fn_name)
    assert attached == "present:false", (
        f"with its store attached the function answered {attached!r}, expected 'present:false'"
    )

    held = _in_use_refusal(cf, store)
    assert held == (
        "CannotDeleteEntityWhileInUse",
        f"Cannot delete KeyValueStore {store} because it is associated with a function",
    ), f"deleting the attached store answered {held!r}"

    cf.update_function(Name=fn_name, IfMatch=created["ETag"], FunctionConfig=base,
                       FunctionCode=_CODE.encode())

    config = cf.describe_function(Name=fn_name)["FunctionSummary"]["FunctionConfig"]
    left = config.get("KeyValueStoreAssociations", {"Quantity": 0})
    assert left.get("Quantity") == 0 and not left.get("Items"), (
        f"after an update without KeyValueStoreAssociations the function still lists {left!r}"
    )

    detached = _probe(cf, fn_name)
    assert detached == _DETACHED, (
        f"after the detaching update the function answered {detached!r}, expected {_DETACHED!r}"
    )

    _delete_store_once_free(ctx, cf, store)
    try:
        leftover = cf.describe_key_value_store(Name=store)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert err == ("EntityNotFound", "The specified KeyValueStore does not exist."), (
            f"reading the deleted store answered {err!r}"
        )
    else:
        raise AssertionError(f"the deleted store still describes: {leftover['KeyValueStore']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
