"""key-value-store-s3-import-serves-imported-pairs-to-function."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-value-store-s3-import-serves-imported-pairs-to-function"
GROUP = "key-value-store"
SERVICES = ["cloudfront"]

_IMPORTED_KEYS = ("colour", "size", "region-hint")
_NEVER_IMPORTED = "not-in-the-file"

_HANDLER = """
import cf from 'cloudfront';
const store = cf.kvs('%(kvs_id)s');
async function handler(event) {
    const found = {};
    const keys = %(keys)s;
    for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        try {
            found[k] = await store.get(k);
        } catch (e) {
            found[k] = null;
        }
    }
    found['%(missing)s'] = await store.exists('%(missing)s');
    return {
        statusCode: 200,
        statusDescription: 'OK',
        headers: {'content-type': {value: 'application/json'}},
        body: JSON.stringify(found)
    };
}
"""

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_VIEWER_REQUEST = json.dumps({
    "version": "1.0",
    "context": {"eventType": "viewer-request"},
    "viewer": {"ip": "198.51.100.24"},
    "request": {"method": "GET", "uri": "/lookup", "querystring": {}, "headers": {}, "cookies": {}},
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    listed = s3.list_object_versions(Bucket=bucket)
    for v in listed.get("Versions", []) + listed.get("DeleteMarkers", []):
        s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _delete_store(cf, name: str) -> None:
    # A store still processing its import cannot be deleted; wait for it to leave PROVISIONING.
    current = _wait_for(
        lambda: cf.describe_key_value_store(Name=name),
        lambda r: r["KeyValueStore"]["Status"] != "PROVISIONING",
        budget_s=300, what=f"key value store {name} leaving PROVISIONING before delete",
    )
    cf.delete_key_value_store(Name=name, IfMatch=current["ETag"])


def _delete_function(cf, name: str) -> None:
    etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
    cf.delete_function(Name=name, IfMatch=etag)


def _body(response: dict) -> str:
    """The text body of a function-generated response, in either body form the runtime returns."""
    body = response["body"]
    return body["data"] if isinstance(body, dict) else body


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A key value store created with an S3 import source reaches READY holding exactly the file's
    pairs: a function associated with it reads each imported value and finds no key the file lacked.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-create.html
    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-create-s3-kvp.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    # A TestFunction server error is a result, never something to retry.
    tester = ctx.client("cloudfront", config=Config(retries={"mode": "standard", "max_attempts": 1}))

    bucket = ctx.unique_name("sim2real-kvs-import-").lower()[:63]
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # Values minted per run, so only a store that really read this file can return them.
    expected = {k: f"v-{secrets.token_hex(6)}" for k in _IMPORTED_KEYS}
    source_key = "pairs/import.json"
    document = {"data": [{"key": k, "value": v} for k, v in expected.items()]}
    s3.put_object(Bucket=bucket, Key=source_key, Body=json.dumps(document).encode(),
                  ContentType="application/json")

    store_name = ctx.unique_name("sim2real-kvs-imp-")[:64]
    created = cf.create_key_value_store(
        Name=store_name,
        Comment="sim2real import from s3",
        ImportSource={"SourceType": "S3", "SourceARN": f"arn:aws:s3:::{bucket}/{source_key}"},
    )
    ctx.on_cleanup(_teardown(lambda: _delete_store(cf, store_name), "EntityNotFound"))
    store = created["KeyValueStore"]
    assert store["Name"] == store_name, f"created store is named {store['Name']!r}, sent {store_name!r}"
    assert re.fullmatch(_UUID, store["Id"]), f"the created store's Id is not a UUID: {len(store['Id'])} chars"
    arn_shape = rf"arn:aws[a-z-]*:cloudfront::{ctx.account}:key-value-store/{re.escape(store['Id'])}"
    assert re.fullmatch(arn_shape, store["ARN"]), (
        "the created store's ARN is not arn:<partition>:cloudfront::<account>:key-value-store/<Id>"
    )
    assert store["Status"] in ("PROVISIONING", "READY"), (
        f"a store created from an import source started as {store['Status']!r}"
    )

    settled = _wait_for(
        lambda: cf.describe_key_value_store(Name=store_name)["KeyValueStore"],
        lambda s: s["Status"] != "PROVISIONING",
        budget_s=min(600.0, max(60.0, (ctx.time_left() or 900.0) - 240)),
        what="the import into the key value store finishing",
    )
    assert settled["Status"] == "READY", (
        f"the store processing a valid import file ended {settled['Status']!r}, expected 'READY'"
    )
    assert settled["Id"] == store["Id"] and settled["ARN"] == store["ARN"], (
        "DescribeKeyValueStore names a different store id or ARN than the create returned"
    )

    fn_name = ctx.unique_name("sim2real-kvs-imp-fn-")[:64]
    code = _HANDLER % {"kvs_id": store["Id"], "keys": json.dumps(list(_IMPORTED_KEYS)),
                       "missing": _NEVER_IMPORTED}
    fn = cf.create_function(
        Name=fn_name,
        FunctionConfig={
            "Comment": "sim2real reads imported pairs",
            "Runtime": "cloudfront-js-2.0",
            "KeyValueStoreAssociations": {"Quantity": 1, "Items": [{"KeyValueStoreARN": store["ARN"]}]},
        },
        FunctionCode=code.encode(),
    )
    ctx.on_cleanup(_teardown(lambda: _delete_function(cf, fn_name), "NoSuchFunctionExists"))

    def _serve() -> dict:
        result = tester.test_function(Name=fn_name, IfMatch=fn["ETag"], Stage="DEVELOPMENT",
                                  EventObject=_VIEWER_REQUEST)["TestResult"]
        return {"error": result.get("FunctionErrorMessage") or "",
                "output": result.get("FunctionOutput") or ""}

    def _parsed(served: dict):
        """The function's returned status and decoded body, or None while it cannot be read yet."""
        if served["error"]:
            return None
        try:
            response = json.loads(served["output"])["response"]
            return response["statusCode"], json.loads(_body(response))
        except (ValueError, KeyError, TypeError):
            return None

    # The imported pairs reach the function runtime asynchronously after READY, so an early run
    # may fail or miss a key; poll until every imported key is served, then grade the last run.
    def _all_served(served: dict) -> bool:
        parsed = _parsed(served)
        return (parsed is not None and parsed[0] == 200 and isinstance(parsed[1], dict)
                and all(parsed[1].get(k) is not None for k in _IMPORTED_KEYS))

    budget_s = min(240.0, max(30.0, (ctx.time_left() or 900.0) - 120))
    deadline = time.monotonic() + budget_s
    delay = 2.0
    served = _serve()
    while not _all_served(served) and time.monotonic() < deadline:
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
        served = _serve()
    parsed = _parsed(served)
    assert parsed is not None, (
        f"the associated function never served a readable response within {budget_s:.0f}s; "
        f"last error {served['error']!r}, last output {served['output']!r}"
    )
    status, seen = parsed
    assert status == 200, f"function returned status {status!r}; last output {served['output']!r}"
    want = dict(expected)
    want[_NEVER_IMPORTED] = False
    assert seen == want, f"the function read {seen!r} from the imported store, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
