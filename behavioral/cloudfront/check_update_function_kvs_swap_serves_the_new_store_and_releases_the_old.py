"""update-function-kvs-swap-serves-the-new-store-and-releases-the-old."""
from __future__ import annotations

import json
import secrets
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-kvs-swap-serves-the-new-store-and-releases-the-old"
GROUP = "key-value-store"
SERVICES = ["cloudfront"]

_LOOKUP_KEY = "route-target"

# cf.kvs() with no argument opens whichever single store the function is associated with.
_SOURCE = """import cf from 'cloudfront';
const handle = cf.kvs();
async function handler(event) {
    let found;
    try {
        found = 'value:' + await handle.get('%s');
    } catch (err) {
        found = 'missing';
    }
    return { statusCode: 200, statusDescription: 'OK', body: { encoding: 'text', data: found } };
}
""" % _LOOKUP_KEY

_EVENT = json.dumps({
    "version": "1.0",
    "context": {"eventType": "viewer-request"},
    "viewer": {"ip": "192.0.2.44"},
    "request": {"method": "GET", "uri": "/swap", "querystring": {}, "headers": {}, "cookies": {}},
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, ctx, cap_s: float = 240.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value at the deadline."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 90.0))
    deadline = time.monotonic() + budget
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _delete_when_released(cf, name: str) -> None:
    """Delete the store; a function's release of it can lag, so wait out an in-use refusal."""
    delay = 1.0
    for attempt in range(8):
        try:
            cf.delete_key_value_store(Name=name,
                                      IfMatch=cf.describe_key_value_store(Name=name)["ETag"])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "CannotDeleteEntityWhileInUse" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _drop_store(cf, name: str) -> None:
    """Delete the store with its current ETag and wait until a read answers EntityNotFound."""
    _delete_when_released(cf, name)
    for _ in range(30):
        try:
            cf.describe_key_value_store(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"key value store {name} still readable after its delete")


def _drop_function(cf, name: str) -> None:
    cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"])


def _make_store(ctx, cf, kvs, label: str, value: str) -> tuple:
    """A READY store holding ``_LOOKUP_KEY`` = ``value``; returns its name and ARN."""
    name = ctx.unique_name(f"sim2real-swap-{label}-")[:64]
    made = cf.create_key_value_store(Name=name, Comment=f"swap {label}")
    ctx.on_cleanup(_teardown(lambda n=name: _drop_store(cf, n), "EntityNotFound"))
    arn = made["KeyValueStore"]["ARN"]
    _poll(lambda n=name: cf.describe_key_value_store(Name=n)["KeyValueStore"]["Status"],
          lambda s: s == "READY", f"store {name} reaching READY", ctx)
    etag = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    kvs.put_key(KvsARN=arn, Key=_LOOKUP_KEY, Value=value, IfMatch=etag)
    return name, arn


def _read_outcome(read) -> tuple:
    """``("readable", "")`` when ``read()`` succeeds, else the error's code and message."""
    try:
        read()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "readable", ""


def _associated(summary: dict) -> list:
    assoc = summary["FunctionConfig"].get("KeyValueStoreAssociations") or {}
    return [item["KeyValueStoreARN"] for item in assoc.get("Items") or []]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateFunction naming a different store in KeyValueStoreAssociations moves the function's
    cf.kvs() reads to that store, and the store it left can then be deleted while the function lives.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-associate.html
    """
    cf = ctx.client("cloudfront")
    kvs = ctx.client("cloudfront-keyvaluestore")
    # A TestFunction server error is a result, not something to retry.
    runner = ctx.client("cloudfront", config=Config(retries={"mode": "standard", "max_attempts": 1}))

    first_value = f"first-{secrets.token_hex(5)}"
    second_value = f"second-{secrets.token_hex(5)}"
    first_name, first_arn = _make_store(ctx, cf, kvs, "a", first_value)
    _, second_arn = _make_store(ctx, cf, kvs, "b", second_value)

    fn = ctx.unique_name("sim2real-swap-fn-")[:64]
    base = {"Comment": "reads its associated store", "Runtime": "cloudfront-js-2.0"}
    created = cf.create_function(
        Name=fn,
        FunctionConfig=dict(base, KeyValueStoreAssociations={
            "Quantity": 1, "Items": [{"KeyValueStoreARN": first_arn}]}),
        FunctionCode=_SOURCE.encode(),
    )
    ctx.on_cleanup(_teardown(lambda: _drop_function(cf, fn), "NoSuchFunctionExists"))

    def served(etag: str) -> str:
        result = runner.test_function(Name=fn, IfMatch=etag, Stage="DEVELOPMENT",
                                      EventObject=_EVENT.encode())["TestResult"]
        if result.get("FunctionErrorMessage"):
            return "error:" + result["FunctionErrorMessage"]
        body = json.loads(result["FunctionOutput"])["response"]["body"]
        return body["data"] if isinstance(body, dict) else body

    # A key put moments ago reaches the function runtime asynchronously, so poll to the value.
    _poll(lambda: served(created["ETag"]), lambda v: v == f"value:{first_value}",
          "the function to read the first store's value", ctx)

    swapped = cf.update_function(
        Name=fn, IfMatch=created["ETag"],
        FunctionConfig=dict(base, KeyValueStoreAssociations={
            "Quantity": 1, "Items": [{"KeyValueStoreARN": second_arn}]}),
        FunctionCode=_SOURCE.encode(),
    )
    described = cf.describe_function(Name=fn, Stage="DEVELOPMENT")
    assert _associated(described["FunctionSummary"]) == [second_arn], (
        f"after the swap DescribeFunction lists {len(_associated(described['FunctionSummary']))} "
        "association(s), not only the second store"
    )
    assert described["ETag"] == swapped["ETag"], "DescribeFunction's ETag differs from UpdateFunction's"

    _poll(lambda: served(swapped["ETag"]), lambda v: v == f"value:{second_value}",
          "the function to read the second store's value", ctx)

    # The store the function left is no longer in use: its delete succeeds with the function alive.
    _delete_when_released(cf, first_name)
    gone = _poll(lambda: _read_outcome(lambda: cf.describe_key_value_store(Name=first_name)),
                 lambda c: c[0] != "readable", "the released store's delete to land", ctx)
    assert gone == ("EntityNotFound", "The specified KeyValueStore does not exist."), (
        f"reading the deleted first store answered {gone!r}"
    )
    still = cf.describe_function(Name=fn, Stage="DEVELOPMENT")["FunctionSummary"]
    assert _associated(still) == [second_arn], (
        "deleting the released store changed the function's association"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
