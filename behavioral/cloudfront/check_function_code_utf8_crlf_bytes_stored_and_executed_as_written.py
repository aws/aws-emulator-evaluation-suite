"""function-code-utf8-crlf-bytes-stored-and-executed-as-written."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-code-utf8-crlf-bytes-stored-and-executed-as-written"
GROUP = "representation"
SERVICES = ["cloudfront"]

_EVENT = {
    "version": "1.0",
    "context": {"eventType": "viewer-request"},
    "viewer": {"ip": "198.51.100.10"},
    "request": {"method": "GET", "uri": "/index.html", "headers": {}, "cookies": {}, "querystring": {}},
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _source(mark: str) -> bytes:
    """Function source with CRLF line ends and multi-byte UTF-8 in a comment and a string literal."""
    lines = [
        "// café ☕ — viewer request",
        "function handler(event) {",
        "    var request = event.request;",
        "    var word = 'café☕';",
        "    request.headers['x-word-length'] = { value: String(word.length) };",
        f"    request.headers['x-mark'] = {{ value: '{mark}' }};",
        "    return request;",
        "}",
        "",
    ]
    return "\r\n".join(lines).encode("utf-8")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function's code with CRLF line ends and multi-byte UTF-8 reads back byte for byte, and
    TestFunction runs it as UTF-8 text: the literal counts characters, not bytes.
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-fnutf8-")
    mark = name.rsplit("-", 1)[-1]
    code = _source(mark)
    comment = f"utf8 crlf {mark}"

    created = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": comment, "Runtime": "cloudfront-js-2.0"},
        FunctionCode=code,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"]),
            "NoSuchFunctionExists",
        )
    )
    assert created["FunctionSummary"]["Name"] == name, (
        f"create returned Name {created['FunctionSummary']['Name']!r}, expected {name!r}"
    )

    stored = cf.get_function(Name=name, Stage="DEVELOPMENT")
    body = stored["FunctionCode"].read()
    assert body == code, f"GetFunction returned {len(body)} bytes {body!r}, expected {len(code)} bytes {code!r}"
    assert body.count(b"\r\n") == code.count(b"\r\n"), f"CRLF count changed: {body!r}"

    described = cf.describe_function(Name=name, Stage="DEVELOPMENT")
    summary = described["FunctionSummary"]
    assert summary["FunctionConfig"]["Comment"] == comment, (
        f"DescribeFunction Comment {summary['FunctionConfig']['Comment']!r}, expected {comment!r}"
    )
    assert summary["FunctionConfig"]["Runtime"] == "cloudfront-js-2.0", (
        f"DescribeFunction Runtime {summary['FunctionConfig']['Runtime']!r}, expected 'cloudfront-js-2.0'"
    )
    assert summary["FunctionMetadata"]["Stage"] == "DEVELOPMENT", (
        f"DescribeFunction Stage {summary['FunctionMetadata']['Stage']!r}, expected 'DEVELOPMENT'"
    )
    assert stored["ETag"] == described["ETag"], (
        f"GetFunction ETag {stored['ETag']!r} differs from DescribeFunction ETag {described['ETag']!r}"
    )

    result = cf.test_function(
        Name=name,
        IfMatch=described["ETag"],
        Stage="DEVELOPMENT",
        EventObject=json.dumps(_EVENT).encode(),
    )["TestResult"]
    assert result.get("FunctionErrorMessage", "") == "", (
        f"TestFunction reported an error: {result.get('FunctionErrorMessage')!r}"
    )
    output = json.loads(result["FunctionOutput"])
    headers = output["request"]["headers"]
    assert headers["x-word-length"] == {"value": "5"}, (
        f"x-word-length header {headers.get('x-word-length')!r}; 'café☕' is 5 characters, 9 UTF-8 bytes"
    )
    assert headers["x-mark"] == {"value": mark}, f"x-mark header {headers.get('x-mark')!r}, expected {mark!r}"
    assert output["request"]["uri"] == "/index.html", f"request uri became {output['request']['uri']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
