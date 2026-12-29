"""percent-encoded-slash-stays-inside-one-path-parameter."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "percent-encoded-slash-stays-inside-one-path-parameter"
GROUP = "routing"
SERVICES = ["apigateway"]

_STAGE = "files"


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; it returns quietly only on the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url: str):
    """(status, parsed JSON body or raw text) of a GET; status None when no answer came back."""
    try:
        with urllib.request.urlopen(url, timeout=20, context=_ssl_context(ctx.http_verify)) as resp:
            status, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        status, text = exc.code, exc.read().decode()
    except OSError:
        return None, ""
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A %2F inside one path segment does not split it: /docs/a%2Fb routes to /docs/{name}, which
    binds the segment still percent-encoded, while the literal /docs/a/b matches no resource.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-settings-method-request.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-enc-slash-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

    roots = [r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(roots) == 1, f"a new REST API listed {len(roots)} root resources"
    docs = ag.create_resource(restApiId=api_id, parentId=roots[0], pathPart="docs")["id"]
    name = ag.create_resource(restApiId=api_id, parentId=docs, pathPart="{name}")["id"]
    ag.put_method(restApiId=api_id, resourceId=name, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=name, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=name, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=name, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json":
                           '{"name": "$input.params(\'name\')", "route": "$context.resourcePath"}'},
    )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/docs"

    want = (200, {"name": "plain", "route": "/docs/{name}"})
    left = ctx.time_left()
    deadline = time.monotonic() + (150.0 if left is None else max(10.0, min(150.0, left - 60.0)))
    while True:
        got = _fetch(ctx, f"{base}/plain")
        if got == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == want, f"GET /docs/plain answered {got!r}, expected {want!r}"

    got = _fetch(ctx, f"{base}/a%2Fb")
    assert got == (200, {"name": "a%2Fb", "route": "/docs/{name}"}), (
        f"GET /docs/a%2Fb answered {got!r}, expected one segment bound as 'a%2Fb'"
    )

    got = _fetch(ctx, f"{base}/a/b")
    assert got == (403, {"message": "Missing Authentication Token"}), (
        f"GET /docs/a/b answered {got!r}, expected the 403 unmatched-route answer"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
