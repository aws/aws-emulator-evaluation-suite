"""method-added-after-deployment-rejected-at-stage-until-redeployed."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "method-added-after-deployment-rejected-at-stage-until-redeployed"
GROUP = "deployment"
SERVICES = ["apigateway"]

MISSING = {"message": "Missing Authentication Token"}


def _shaped(value: str, width: int, what: str) -> str:
    """``value`` after asserting API Gateway's lowercase alphanumeric id form of ``width`` characters:
    10 for a REST API, 6 for a child resource or a deployment."""
    assert isinstance(value, str) and re.fullmatch(f"[a-z0-9]{{{width}}}", value), (
        f"{what} must be a {width}-character lowercase alphanumeric id, got {value!r}"
    )
    return value


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _gone_ok(undo, *not_found: str):
    """Cleanup wrapper: the named not-found codes count as deleted, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return call


def _remove_api(apigw, api_id: str) -> None:
    """Delete the API, backing off while the per-account DeleteRestApi rate refuses it."""
    wait = 2.0
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 16.0)


def _fetch(ctx, url: str):
    """(status, text, headers) of an unsigned GET, or (None, '', {}) when nothing answered."""
    try:
        with urllib.request.urlopen(url, timeout=15, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8"), dict(resp.headers)
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8"), dict(err.headers)
    except (urllib.error.URLError, OSError):
        return None, "", {}


def _await(ctx, url: str, status_wanted: int, label: str):
    """Poll ``url`` until it answers ``status_wanted``; a deployment reaches the stage asynchronously."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    seen = None
    while True:
        status, text, hdrs = _fetch(ctx, url)
        if status == status_wanted:
            return text, hdrs
        seen = (status, text[:200])
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: expected HTTP {status_wanted}, last saw {seen!r}")
        time.sleep(2.0)


def _mock_get(apigw, api_id: str, parent: str, part: str) -> str:
    """A resource ``part`` under ``parent`` whose GET is a MOCK that names its own path."""
    rid = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    _shaped(rid, 6, f"CreateResource's id for /{part}")
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"route": "$context.resourcePath"}'},
    )
    return rid


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A resource and method added after a deployment are refused at the stage with 403 Missing
    Authentication Token, though TestInvokeMethod serves them, until the API is deployed again.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/updating-api.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-addroute-"),
        description="sim2real route added after deployment",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_gone_ok(lambda: _remove_api(apigw, api_id), "NotFoundException"))
    _shaped(api_id, 10, "CreateRestApi's id")

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    _mock_get(apigw, api_id, root, "orders")
    stage = "prod"
    first = _shaped(
        apigw.create_deployment(restApiId=api_id, stageName=stage)["id"], 6, "the first deployment id"
    )
    base = ctx.rest_api_url(api_id, stage)

    # Positive control: the deployed route is served.
    text, _ = _await(ctx, f"{base}/orders", 200, "the deployed GET /orders")
    assert json.loads(text) == {"route": "/orders"}, f"GET /orders served {text!r}"

    refunds = _mock_get(apigw, api_id, root, "refunds")
    probe = apigw.test_invoke_method(restApiId=api_id, resourceId=refunds, httpMethod="GET")
    assert (probe["status"], json.loads(probe["body"])) == (200, {"route": "/refunds"}), (
        f"TestInvokeMethod must serve the new method from the live configuration, got "
        f"{(probe['status'], probe['body'])!r}"
    )
    snapshot = apigw.get_deployment(restApiId=api_id, deploymentId=first, embed=["apisummary"])
    assert sorted(snapshot["apiSummary"]) == ["/orders"], (
        f"the existing deployment must hold only /orders, got {sorted(snapshot['apiSummary'])!r}"
    )

    for n in range(3):
        status, text, hdrs = _fetch(ctx, f"{base}/refunds")
        assert (status, json.loads(text) if text else None) == (403, MISSING), (
            f"GET /refunds before the redeploy (call {n + 1}) must be refused 403 Missing "
            f"Authentication Token, got {(status, text)!r}"
        )
        kind = {k.lower(): v for k, v in hdrs.items()}.get("x-amzn-errortype")
        assert kind == "MissingAuthenticationTokenException", (
            f"the refusal must name MissingAuthenticationTokenException, got {kind!r}"
        )
    status, text, _ = _fetch(ctx, f"{base}/orders")
    assert (status, text) == (200, '{"route": "/orders"}'), (
        f"the deployed route must keep serving beside the refused one, got {(status, text)!r}"
    )

    second = _shaped(
        apigw.create_deployment(restApiId=api_id, stageName=stage)["id"], 6, "the second deployment id"
    )
    snapshot = apigw.get_deployment(restApiId=api_id, deploymentId=second, embed=["apisummary"])
    assert sorted(snapshot["apiSummary"]) == ["/orders", "/refunds"], (
        f"the new deployment must hold both routes, got {sorted(snapshot['apiSummary'])!r}"
    )
    text, _ = _await(ctx, f"{base}/refunds", 200, "GET /refunds after the redeploy")
    assert json.loads(text) == {"route": "/refunds"}, f"GET /refunds served {text!r}"
    status, text, _ = _fetch(ctx, f"{base}/orders")
    assert (status, text) == (200, '{"route": "/orders"}'), (
        f"GET /orders must still be served after the redeploy, got {(status, text)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
