"""apigw-gateway-response-template-substitutes-context-and-stage-variables."""
from __future__ import annotations

import http.client
import json
import ssl
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-gateway-response-template-substitutes-context-and-stage-variables"
GROUP = "gateway-responses"
SERVICES = ['apigateway']


def _c(fn, **kw):
    """Call an apigateway op, retrying only its per-account mutation throttle."""
    for attempt in range(10):
        try:
            return fn(**kw)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(4.0, 0.3 * (2 ** attempt)))
    raise RuntimeError("unreachable")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, except the named not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rest_api(ctx, **extra):
    """A REST API registered for teardown; returns (api_id, root_resource_id)."""
    ag = ctx.client("apigateway")
    api_id = _c(lambda **kw: ag.create_rest_api(**kw), name=ctx.unique_name("sim2real-behav-apigw-"),
                tags={"sim2real": CHECK}, **extra)["id"]
    ctx.on_cleanup(_teardown(lambda: _c(ag.delete_rest_api, restApiId=api_id), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    return api_id, root_id


def _mock_method(ag, api_id, resource_id, body='{"ok": true}', **method_kw):
    """A GET method answered by a MOCK integration with a fixed 200 body."""
    _c(ag.put_method, restApiId=api_id, resourceId=resource_id, httpMethod="GET",
       authorizationType=method_kw.pop("authorizationType", "NONE"), **method_kw)
    _c(ag.put_integration, restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
       requestTemplates={"application/json": '{"statusCode": 200}'})
    _c(ag.put_method_response, restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200")
    _c(ag.put_integration_response, restApiId=api_id, resourceId=resource_id, httpMethod="GET",
       statusCode="200", responseTemplates={"application/json": body})


def _deploy(ctx, api_id, stage, **kw):
    """A deployment into a new stage, the stage registered for teardown; returns the deployment id."""
    ag = ctx.client("apigateway")
    dep = _c(ag.create_deployment, restApiId=api_id, stageName=stage, **kw)["id"]
    ctx.on_cleanup(_teardown(lambda: _c(ag.delete_stage, restApiId=api_id, stageName=stage),
                             "NotFoundException"))
    return dep


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _request(ctx, method, url, headers=None, body=None):
    """One raw HTTP request; returns (status, lowercased headers, body bytes). 4xx/5xx are results."""
    u = urllib.parse.urlsplit(url)
    conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    kw = {"context": _ssl_context(ctx.http_verify)} if u.scheme == "https" else {}
    conn = conn_cls(u.netloc, timeout=25, **kw)
    try:
        conn.request(method, u.path + (f"?{u.query}" if u.query else ""), body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def _poll(probe, predicate, description, timeout_s=150.0, interval_s=3.0):
    """Poll probe() until predicate holds (stage/permission propagation); raise on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        try:
            last = probe()
        except OSError as exc:
            last = ("connection error", repr(exc))
        else:
            if predicate(last):
                return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description}: not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _stage_url(ctx, api_id, stage, path):
    return f"{ctx.rest_api_url(api_id, stage)}/{path.lstrip('/')}"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A customized INVALID_API_KEY gateway response renders $context.stage, $context.path,
    $context.apiId and $stageVariables in its body template, not just $context.error.*."""
    ag = ctx.client("apigateway")
    api_id, root = _rest_api(ctx, endpointConfiguration={"types": ["REGIONAL"]})
    res = _c(ag.create_resource, restApiId=api_id, parentId=root, pathPart="keyed")["id"]
    _mock_method(ag, api_id, res, apiKeyRequired=True)
    _c(ag.put_gateway_response, restApiId=api_id, responseType="INVALID_API_KEY", responseTemplates={
        "application/json": '{"stage":"$context.stage","tier":"$stageVariables.tier","path":"$context.path",'
                            '"api":"$context.apiId","type":"$context.error.responseType"}'})
    _deploy(ctx, api_id, "live", variables={"tier": "gold"})
    url = _stage_url(ctx, api_id, "live", "/keyed")
    status, _, body = _poll(lambda: _request(ctx, "GET", url), lambda r: r[0] == 403, f"GET {url} with no key")
    got = json.loads(body)
    assert got.get("type") == "INVALID_API_KEY", f"the customized response was not served: {body!r}"
    want = {"stage": "live", "tier": "gold", "path": "/live/keyed", "api": api_id, "type": "INVALID_API_KEY"}
    assert got == want, f"expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
