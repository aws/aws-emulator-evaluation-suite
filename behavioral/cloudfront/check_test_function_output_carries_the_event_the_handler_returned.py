"""test-function-output-carries-the-event-the-handler-returned."""
from __future__ import annotations

import json
import secrets

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-function-output-carries-the-event-the-handler-returned"
GROUP = "functions"
SERVICES = ["cloudfront"]

# A viewer-request handler with two exits: a generated redirect when `next` is in the query string,
# otherwise the request itself with its URI and one header rewritten. Each exit logs one line.
_HANDLER = """
function handler(event) {
    var req = event.request;
    var next = req.querystring['next'];
    if (next && next.value) {
        console.log('redirect ' + req.method + ' ' + req.uri + ' to ' + next.value);
        return {
            statusCode: 302,
            statusDescription: 'Found',
            headers: {
                'location': {value: 'https://www.example.com/' + next.value},
                'x-uri-length': {value: String(req.uri.length)}
            }
        };
    }
    console.log('rewrite ' + req.uri);
    req.uri = req.uri + '/index.html';
    req.headers['x-rewritten-from'] = {value: req.uri.substring(0, req.uri.length - 11)};
    return req;
}
"""


def _event(uri: str, querystring: dict) -> str:
    return json.dumps({
        "version": "1.0",
        "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "192.0.2.44"},
        "request": {"method": "GET", "uri": uri, "querystring": querystring,
                    "headers": {"accept": {"value": "text/html"}}, "cookies": {}},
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


def _delete_function(cf, name: str) -> None:
    etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
    cf.delete_function(Name=name, IfMatch=etag)


def _utilization(result: dict) -> int:
    """ComputeUtilization as the integer percentage the API documents."""
    raw = result["ComputeUtilization"]
    assert raw.isdigit() and 0 <= int(raw) <= 100, f"ComputeUtilization is {raw!r}, not a 0-100 percent"
    return int(raw)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """TestFunction runs the handler on the given event and returns, in FunctionOutput, exactly the
    event object it returned (a generated response or the modified request), with its console.log
    lines in FunctionExecutionLogs and no error.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/test-function.html
    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-event-structure.html
    """
    cf = ctx.client("cloudfront")
    # A TestFunction server error is a result, never something to retry.
    tester = ctx.client("cloudfront", config=Config(retries={"mode": "standard", "max_attempts": 1}))

    name = ctx.unique_name("sim2real-tf-out-")[:64]
    created = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": "sim2real test output", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=_HANDLER.encode(),
    )
    ctx.on_cleanup(_teardown(lambda: _delete_function(cf, name), "NoSuchFunctionExists"))
    etag = created["ETag"]

    # Inputs minted per run, so the expected output is computed here rather than remembered.
    target = f"landing-{secrets.token_hex(4)}"
    redirect_uri = f"/go/{secrets.token_hex(3)}"
    redirected = tester.test_function(
        Name=name, IfMatch=etag, Stage="DEVELOPMENT",
        EventObject=_event(redirect_uri, {"next": {"value": target}}),
    )["TestResult"]
    assert not redirected.get("FunctionErrorMessage"), (
        f"the redirect exit reported an error: {redirected.get('FunctionErrorMessage')!r}"
    )
    summary = redirected["FunctionSummary"]
    assert summary["Name"] == name and summary["FunctionMetadata"]["Stage"] == "DEVELOPMENT", (
        f"the test ran {summary['Name']!r} at {summary['FunctionMetadata']['Stage']!r}, "
        "expected the created function at DEVELOPMENT"
    )
    out = json.loads(redirected["FunctionOutput"])
    assert set(out) == {"response"}, f"a returned response came back under keys {sorted(out)!r}"
    response = out["response"]
    assert (response["statusCode"], response["statusDescription"]) == (302, "Found"), (
        f"FunctionOutput carries status {response['statusCode']!r} {response['statusDescription']!r}"
    )
    want_headers = {
        "location": {"value": f"https://www.example.com/{target}"},
        "x-uri-length": {"value": str(len(redirect_uri))},
    }
    assert response["headers"] == want_headers, (
        f"generated response headers were {response['headers']!r}, expected {want_headers!r}"
    )
    want_log = [f"redirect GET {redirect_uri} to {target}"]
    assert redirected["FunctionExecutionLogs"] == want_log, (
        f"logs were {redirected['FunctionExecutionLogs']!r}, expected {want_log!r}"
    )
    _utilization(redirected)

    plain_uri = f"/docs/{secrets.token_hex(3)}"
    rewritten = tester.test_function(
        Name=name, IfMatch=etag, Stage="DEVELOPMENT",
        EventObject=_event(plain_uri, {"lang": {"value": "en"}}),
    )["TestResult"]
    assert not rewritten.get("FunctionErrorMessage"), (
        f"the rewrite exit reported an error: {rewritten.get('FunctionErrorMessage')!r}"
    )
    out = json.loads(rewritten["FunctionOutput"])
    assert set(out) == {"request"}, f"a returned request came back under keys {sorted(out)!r}"
    request = out["request"]
    assert request["uri"] == f"{plain_uri}/index.html", (
        f"FunctionOutput request uri is {request['uri']!r}, expected {plain_uri + '/index.html'!r}"
    )
    want_request_headers = {"accept": {"value": "text/html"}, "x-rewritten-from": {"value": plain_uri}}
    assert request["headers"] == want_request_headers, (
        f"FunctionOutput request headers were {request['headers']!r}, expected {want_request_headers!r}"
    )
    assert request["querystring"] == {"lang": {"value": "en"}}, (
        f"the untouched query string came back as {request['querystring']!r}"
    )
    assert request["method"] == "GET", f"the untouched method came back as {request['method']!r}"
    assert rewritten["FunctionExecutionLogs"] == [f"rewrite {plain_uri}"], (
        f"logs were {rewritten['FunctionExecutionLogs']!r}, expected {[f'rewrite {plain_uri}']!r}"
    )
    _utilization(rewritten)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
