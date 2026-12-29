"""function-memory-cap-refuses-oversized-buffer."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-memory-cap-refuses-oversized-buffer"
GROUP = "function-limits"
SERVICES = ["cloudfront"]

# The handler holds a string of `kib` KiB and reports its length in a request header.
_SRC = """function handler(event) {
    var kib = parseInt(event.request.querystring.kib.value, 10);
    var held = 'm'.repeat(kib * 1024);
    event.request.headers['x-held-bytes'] = { value: String(held.length) };
    return event.request;
}
"""
_SMALL_KIB = 256   # an eighth of the 2 MB cap
_LARGE_KIB = 3072  # half again over the cap
_MEMORY_ERROR = ("The CloudFront function associated with the CloudFront distribution is invalid "
                 "or could not run. MemoryError")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _viewer_request(kib: int) -> bytes:
    return json.dumps({
        "version": "1.0",
        "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "192.0.2.10"},
        "request": {"method": "GET", "uri": "/memory", "headers": {},
                    "cookies": {}, "querystring": {"kib": {"value": str(kib)}}},
    }).encode("utf-8")


def _test(cf, name: str, etag: str, kib: int) -> dict:
    return cf.test_function(Name=name, IfMatch=etag, Stage="DEVELOPMENT",
                            EventObject=_viewer_request(kib))["TestResult"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFront Function holding a buffer well under its 2 MB memory cap returns its request;
    one holding more than 2 MB fails with MemoryError and no output, and the small case still runs.
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cf-mem-")
    created = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": "sim2real memory cap", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=_SRC.encode("utf-8"),
    )
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"]),
        "NoSuchFunctionExists"))
    etag = created["ETag"]

    small = _test(cf, name, etag, _SMALL_KIB)
    assert small.get("FunctionErrorMessage") == "", (
        f"a 256 KiB buffer failed: {small.get('FunctionErrorMessage')!r}")
    held = json.loads(small["FunctionOutput"])["request"]["headers"]["x-held-bytes"]["value"]
    assert held == str(_SMALL_KIB * 1024), f"the 256 KiB run reported {held!r} bytes held"

    large = _test(cf, name, etag, _LARGE_KIB)
    assert large.get("FunctionErrorMessage") == _MEMORY_ERROR, (
        f"a 3 MiB buffer gave error {large.get('FunctionErrorMessage')!r}, "
        f"output {large.get('FunctionOutput')!r}")
    assert json.loads(large["FunctionOutput"] or "{}") == {}, (
        f"the failed run still returned an event: {large['FunctionOutput']!r}")

    again = _test(cf, name, etag, _SMALL_KIB)
    assert again.get("FunctionErrorMessage") == "", (
        f"after the memory failure a 256 KiB buffer failed: {again.get('FunctionErrorMessage')!r}")
    held = json.loads(again["FunctionOutput"])["request"]["headers"]["x-held-bytes"]["value"]
    assert held == str(_SMALL_KIB * 1024), f"after the memory failure {held!r} bytes were held"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
