"""update-function-association-to-missing-kvs-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-association-to-missing-kvs-rejected"
GROUP = "key-value-store"
SERVICES = ["cloudfront"]

_RESULT_HEADER = "x-kvs-result"

_SOURCE = """import cf from 'cloudfront';

async function handler(event) {
    const request = event.request;
    let note;
    try {
        note = 'has-key:' + (await cf.kvs().exists('locale-default'));
    } catch (e) {
        note = 'threw:' + e.name;
    }
    request.headers['%s'] = { value: note };
    return request;
}
""" % _RESULT_HEADER

_REQUEST_EVENT = json.dumps({
    "version": "1.0",
    "context": {"eventType": "viewer-request"},
    "viewer": {"ip": "203.0.113.45"},
    "request": {"method": "GET", "uri": "/locale", "querystring": {}, "headers": {}, "cookies": {}},
}).encode()


def _guarded(undo, gone_code: str):
    """Run ``undo``; a ``gone_code`` answer means already deleted, any other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return call


def _expect_refusal(fn) -> tuple[str, str]:
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _until_ready(cf, name: str) -> None:
    stop = time.monotonic() + 180
    while True:
        state = cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"]
        if state == "READY":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"key value store {name} stuck in {state!r}")
        time.sleep(2)


def _run_test(cf, name: str, etag: str) -> str:
    out = cf.test_function(Name=name, IfMatch=etag, Stage="DEVELOPMENT",
                           EventObject=_REQUEST_EVENT)["TestResult"]
    assert out.get("FunctionErrorMessage", "") == "", (
        f"TestFunction reported a failure: {out.get('FunctionErrorMessage')!r}"
    )
    header = json.loads(out["FunctionOutput"])["request"]["headers"].get(_RESULT_HEADER)
    assert isinstance(header, dict), f"the function returned no {_RESULT_HEADER} header: {header!r}"
    return header["value"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateFunction naming a key value store ARN that was never created is refused and leaves the
    function as it was; the identical call naming an existing store succeeds.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-associate.html
    """
    cf = ctx.client("cloudfront")
    store = ctx.unique_name("sim2real-kvsmissing-")
    real_arn = cf.create_key_value_store(
        Name=store, Comment="existing store", Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )["KeyValueStore"]["ARN"]
    ctx.on_cleanup(_guarded(
        lambda: cf.delete_key_value_store(Name=store,
                                          IfMatch=cf.describe_key_value_store(Name=store)["ETag"]),
        "EntityNotFound",
    ))
    parsed = re.fullmatch(
        rf"(arn:aws[a-z-]*:cloudfront::{ctx.account}:key-value-store/)[0-9a-fA-F-]{{36}}", real_arn)
    assert parsed, f"the store ARN has an unexpected form: {real_arn!r}"
    missing_arn = parsed.group(1) + str(uuid.uuid4())
    _until_ready(cf, store)

    fn_name = ctx.unique_name("sim2real-kvsmissing-fn-")
    base = {"Comment": "association target varies", "Runtime": "cloudfront-js-2.0"}
    made = cf.create_function(Name=fn_name, FunctionConfig=base, FunctionCode=_SOURCE.encode(),
                              Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(_guarded(
        lambda: cf.delete_function(Name=fn_name, IfMatch=cf.describe_function(Name=fn_name)["ETag"]),
        "NoSuchFunctionExists",
    ))
    etag = made["ETag"]

    def associate(arn: str):
        return lambda: cf.update_function(
            Name=fn_name, IfMatch=etag, FunctionCode=_SOURCE.encode(),
            FunctionConfig=dict(base, KeyValueStoreAssociations={
                "Quantity": 1, "Items": [{"KeyValueStoreARN": arn}]}))

    refusal = _expect_refusal(associate(missing_arn))
    assert refusal == (
        "InvalidArgument",
        f"The parameter KeyValueStoreAssociationArn is invalid; {missing_arn} was not found.",
    ), (
        f"associating a never-created store answered {refusal!r}"
    )

    after = cf.describe_function(Name=fn_name)
    assert after["ETag"] == etag, "the refused update still changed the function's ETag"
    kept = after["FunctionSummary"]["FunctionConfig"].get("KeyValueStoreAssociations", {"Quantity": 0})
    assert kept.get("Quantity") == 0 and not kept.get("Items"), (
        f"the refused update left associations {kept!r}"
    )
    unbound = _run_test(cf, fn_name, etag)
    assert unbound == "threw:InternalError", (
        f"after the refused update the function answered {unbound!r}, expected no store to read"
    )

    accepted = associate(real_arn)()
    assert accepted["ETag"] != etag, "the accepted association left the ETag unchanged"
    bound = _run_test(cf, fn_name, accepted["ETag"])
    assert bound == "has-key:false", (
        f"with the existing store associated the function answered {bound!r}, expected 'has-key:false'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
