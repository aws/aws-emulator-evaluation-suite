"""function-query-string-multivalue-entries-reach-handler-in-order."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-query-string-multivalue-entries-reach-handler-in-order"
GROUP = "function-runtime"
SERVICES = ["cloudfront"]

# Reports what it saw of the repeated key, then flattens the query into one sorted string.
_CODE = """function handler(event) {
    var req = event.request;
    var color = req.querystring['color'];
    var seen = color.multiValue ? color.multiValue.map(function (e) { return e.value; }) : [];
    req.headers['x-color-first'] = { value: color.value };
    req.headers['x-color-all'] = { value: seen.join('|') };
    var pairs = [];
    Object.keys(req.querystring).forEach(function (key) {
        var entry = req.querystring[key];
        var values = entry.multiValue ? entry.multiValue : [entry];
        values.forEach(function (v) { pairs.push(key + '=' + v.value); });
    });
    req.querystring = pairs.sort().join('&');
    return req;
}
"""

_EVENT = {
    "version": "1.0",
    "context": {"eventType": "viewer-request"},
    "viewer": {"ip": "198.51.100.31"},
    "request": {
        "method": "GET",
        "uri": "/catalog/list",
        "querystring": {
            "size": {"value": "m"},
            "color": {
                "value": "teal",
                "multiValue": [{"value": "teal"}, {"value": "amber"}, {"value": "cobalt"}],
            },
        },
        "headers": {},
        "cookies": {},
    },
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A repeated query string key reaches a cloudfront-js-2.0 handler as a multiValue array in
    request order beside its first value, and a query the handler rewrites to a string is returned.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-event-structure.html
    """
    cf = ctx.client("cloudfront")
    # A server-side failure is a result, not something to retry.
    tester = ctx.client("cloudfront", config=Config(retries={"total_max_attempts": 1}))
    name = ctx.unique_name("sim2real-behav-cff-mv-")

    created = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": "sim2real repeated query keys", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=_CODE.encode(),
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=name: cf.delete_function(
                Name=n, IfMatch=cf.describe_function(Name=n)["ETag"]
            ),
            "NoSuchFunctionExists",
        )
    )

    result = tester.test_function(
        Name=name, IfMatch=created["ETag"], EventObject=json.dumps(_EVENT).encode()
    )["TestResult"]
    error = result.get("FunctionErrorMessage")
    assert not error, f"the handler failed on a repeated query key: {error!r}"
    output = json.loads(result["FunctionOutput"])["request"]
    headers = output["headers"]
    first = headers.get("x-color-first", {}).get("value")
    assert first == "teal", f"the repeated key's value was {first!r}, not its first entry 'teal'"
    seen = headers.get("x-color-all", {}).get("value")
    assert seen == "teal|amber|cobalt", (
        f"the handler saw multiValue {seen!r}, not the three entries in request order"
    )
    query = output["querystring"]
    assert query == "color=amber&color=cobalt&color=teal&size=m", (
        f"the rewritten query string came back as {query!r}"
    )
    assert output["uri"] == "/catalog/list", f"the handler returned uri {output['uri']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
