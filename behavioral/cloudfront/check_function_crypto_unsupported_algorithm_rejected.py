"""function-crypto-unsupported-algorithm-rejected."""
from __future__ import annotations

import hashlib
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-crypto-unsupported-algorithm-rejected"
GROUP = "functions"
SERVICES = ["cloudfront"]

_PROBE_HEADER = "x-algo-outcome"

#: Hashes the URI with the algorithm the query names and records the outcome, caught or not.
_GUARDED = """const crypto = require('crypto');

function handler(event) {
    const req = event.request;
    try {
        const h = crypto.createHash(req.querystring.algo.value);
        h.update(req.uri);
        req.headers['%s'] = {value: 'ok:' + h.digest('hex')};
    } catch (e) {
        req.headers['%s'] = {value: 'err:' + e.name + ':' + e.message};
    }
    return req;
}
""" % (_PROBE_HEADER, _PROBE_HEADER)

#: The same hash with no guard, so a refused algorithm escapes the handler.
_UNGUARDED = """const crypto = require('crypto');

function handler(event) {
    const req = event.request;
    req.headers['%s'] = {value: crypto.createHash(req.querystring.algo.value).update(req.uri).digest('hex')};
    return req;
}
""" % _PROBE_HEADER


def _delete_fn(cf, name: str) -> None:
    try:
        tag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
        cf.delete_function(Name=name, IfMatch=tag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _new_function(ctx, cf, source: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-cfalgo-")
    out = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": "hash algorithm probe", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=source.encode(),
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    ctx.on_cleanup(lambda n=name: _delete_fn(cf, n))
    return name, out["ETag"]


def _event(uri: str, algo: str) -> bytes:
    return json.dumps({
        "version": "1.0",
        "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "198.51.100.40"},
        "request": {
            "method": "GET",
            "uri": uri,
            "querystring": {"algo": {"value": algo}},
            "headers": {"host": {"value": "www.example.com"}},
            "cookies": {},
        },
    }).encode()


def _test(cf, name: str, etag: str, event: bytes) -> dict:
    return cf.test_function(Name=name, IfMatch=etag, Stage="DEVELOPMENT",
                            EventObject=event)["TestResult"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A CloudFront function's crypto.createHash refuses sha512, which the runtime does not offer,
    with a TypeError a handler can catch; uncaught it fails the test, while sha256 hashes normally.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-javascript-runtime-20.html
    """
    cf = ctx.client("cloudfront")
    uri = f"/digest/{ctx.unique_name('u-')}"

    guarded, guarded_etag = _new_function(ctx, cf, _GUARDED)
    control = _test(cf, guarded, guarded_etag, _event(uri, "sha256"))
    assert control.get("FunctionErrorMessage", "") == "", (
        f"the sha256 control failed: {control.get('FunctionErrorMessage')!r}"
    )
    control_req = json.loads(control["FunctionOutput"])["request"]
    expected_ok = "ok:" + hashlib.sha256(uri.encode()).hexdigest()
    assert control_req["headers"].get(_PROBE_HEADER) == {"value": expected_ok}, (
        f"the sha256 control recorded {control_req['headers'].get(_PROBE_HEADER)!r}, "
        f"expected {expected_ok!r}"
    )

    caught = _test(cf, guarded, guarded_etag, _event(uri, "sha512"))
    assert caught.get("FunctionErrorMessage", "") == "", (
        f"the guarded handler still failed: {caught.get('FunctionErrorMessage')!r}"
    )
    caught_req = json.loads(caught["FunctionOutput"])["request"]
    recorded = caught_req["headers"].get(_PROBE_HEADER)
    expected_err = "err:TypeError:not supported algorithm: \"sha512\""
    assert recorded == {"value": expected_err}, (
        f"sha512 under a guard recorded {recorded!r}, expected {expected_err!r}"
    )

    bare, bare_etag = _new_function(ctx, cf, _UNGUARDED)
    failed = _test(cf, bare, bare_etag, _event(uri, "sha512"))
    message = failed.get("FunctionErrorMessage", "")
    assert message == (
        "The CloudFront function associated with the CloudFront distribution is invalid or could "
        "not run. TypeError: not supported algorithm: \"sha512\""
    ), f"the unguarded sha512 hash left FunctionErrorMessage {message!r}"
    assert json.loads(failed["FunctionOutput"]) == {}, (
        f"a handler that threw returned an event: {failed['FunctionOutput']!r}"
    )
    passed = _test(cf, bare, bare_etag, _event(uri, "sha256"))
    bare_req = json.loads(passed["FunctionOutput"])["request"]
    assert bare_req["headers"].get(_PROBE_HEADER) == {"value": expected_ok[3:]}, (
        f"the unguarded sha256 call recorded {bare_req['headers'].get(_PROBE_HEADER)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
