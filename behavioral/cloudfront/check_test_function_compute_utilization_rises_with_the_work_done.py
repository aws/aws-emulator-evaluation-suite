"""test-function-compute-utilization-rises-with-the-work-done."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-function-compute-utilization-rises-with-the-work-done"
GROUP = "functions"
SERVICES = ["cloudfront"]

#: A viewer-request handler whose work is set by the `kib` query argument: it splits and rejoins
#: a string of that many KiB, so one function runs a near-empty test and a busy one, and reports
#: the rejoined length in a header.
_CODE = """function handler(event) {
    var q = event.request.querystring;
    var kib = q.kib ? parseInt(q.kib.value, 10) : 0;
    var rejoined = 'k'.repeat(kib * 1024).split('k').join('q');
    event.request.headers['x-work-done'] = { value: String(kib) + ':' + String(rejoined.length) };
    return event.request;
}
"""
#: KiB the busy test splits and rejoins; it stays well inside the time limit.
_BUSY_KIB = 6
#: Light and busy tests each run this many times; the median busy run is graded.
_RUNS = 3


def _expected_header(kib: int) -> str:
    """The header value the handler writes: the rejoined string is as long as the input."""
    return f"{kib}:{kib * 1024}"


def _event(kib: int | None) -> bytes:
    query = {} if kib is None else {"kib": {"value": str(kib)}}
    return json.dumps({
        "version": "1.0",
        "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "198.51.100.10"},
        "request": {"method": "GET", "uri": "/index.html", "headers": {},
                    "cookies": {}, "querystring": query},
    }).encode()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _percent(result: dict, label: str) -> int:
    raw = result.get("ComputeUtilization")
    assert isinstance(raw, str) and raw.isdigit(), (
        f"the {label} test reported ComputeUtilization {raw!r}, expected an integer string"
    )
    value = int(raw)
    assert 0 <= value <= 100, f"the {label} test reported {value!r}%, outside 0..100"
    return value


def _run_test(cf, name: str, etag: str, kib: int | None, label: str) -> dict:
    result = cf.test_function(
        Name=name, IfMatch=etag, Stage="DEVELOPMENT", EventObject=_event(kib)
    )["TestResult"]
    assert result.get("FunctionErrorMessage", "") == "", (
        f"the {label} test failed: {result.get('FunctionErrorMessage')!r}"
    )
    assert result["FunctionSummary"]["Name"] == name, (
        f"the {label} test summarises function {result['FunctionSummary'].get('Name')!r}"
    )
    return result


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TestFunction reports ComputeUtilization as an integer percent of the allowed run time, and
    tests running far more work in the same function report a typical percentage above any empty test's.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/test-function.html
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cfu-")
    created = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": "sim2real compute utilization", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=_CODE.encode(),
    )
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"]),
        "NoSuchFunctionExists"))
    etag = created["ETag"]
    assert isinstance(etag, str) and etag, f"CreateFunction returned ETag {etag!r}"

    # A test's reported utilization carries over from the tests before it, so every light test
    # runs before the first busy one.
    light_pcts: list[int] = []
    for run_no in range(1, _RUNS + 1):
        light = _run_test(cf, name, etag, None, f"light #{run_no}")
        light_out = json.loads(light["FunctionOutput"])
        assert light_out["request"]["headers"]["x-work-done"]["value"] == "0:0", (
            f"light test #{run_no}'s output headers are {light_out['request']['headers']!r}"
        )
        light_pcts.append(_percent(light, f"light #{run_no}"))

    want = _expected_header(_BUSY_KIB)
    busy_pcts: list[int] = []
    for run_no in range(1, _RUNS + 1):
        busy = _run_test(cf, name, etag, _BUSY_KIB, f"busy #{run_no}")
        busy_out = json.loads(busy["FunctionOutput"])
        got = busy_out["request"]["headers"]["x-work-done"]["value"]
        assert got == want, f"busy test #{run_no}'s handler reported {got!r}, expected {want!r}"
        busy_pcts.append(_percent(busy, f"busy #{run_no}"))

    busy_median = sorted(busy_pcts)[_RUNS // 2]
    assert busy_median > max(light_pcts), (
        f"tests rejoining {_BUSY_KIB} KiB used {busy_pcts}% of the allowed time and empty tests "
        f"{light_pcts}%; the busier runs' median must exceed every empty run"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
