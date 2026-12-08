"""update-gateway-response-status-patch-keeps-header-and-body-at-stage."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-gateway-response-status-patch-keeps-header-and-body-at-stage"
GROUP = "gateway-responses"
SERVICES = ["apigateway"]

_HEADER_PARAM = "gatewayresponse.header.X-Unrouted-Marker"
_HEADER_VALUE = "'kept-across-patch'"
_TEMPLATE = '{"reason":"no-such-route"}'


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


def _until_status(ctx, url, want, budget_s=240.0):
    """GET ``url`` until it answers ``want``: a deployment reaches the stage lazily."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 60, 30))
    pause = 1.0
    while True:
        resp = requests.get(url, headers={"Accept": "application/json"}, timeout=30,
                            verify=ctx.http_verify)
        if resp.status_code == want:
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url} never answered {want}; last {resp.status_code} {resp.text[:200]!r}"
            )
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _shape(resp):
    """``(status, marker header, body)`` of an unrouted-path answer."""
    return resp.status_code, resp.headers.get("X-Unrouted-Marker"), json.loads(resp.text)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data", "plane:control")
def run(ctx) -> None:
    """A patch replacing only a gateway response's statusCode leaves its header and template as
    they were, and once redeployed the stage answers the new status with the same header and body.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-gateway-response-using-the-api.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-gwpatch-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": '{"root":"served"}'})

    ag.put_gateway_response(restApiId=api_id, responseType="MISSING_AUTHENTICATION_TOKEN",
                            statusCode="404",
                            responseParameters={_HEADER_PARAM: _HEADER_VALUE},
                            responseTemplates={"application/json": _TEMPLATE})
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="edge", deploymentId=deployment,
                    tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="edge"),
                             "NotFoundException"))

    base = ctx.rest_api_url(api_id, "edge")
    _until_status(ctx, base, 200)
    unrouted = f"{base}/nowhere-at-all"
    before = _shape(_until_status(ctx, unrouted, 404))
    want_before = (404, "kept-across-patch", {"reason": "no-such-route"})
    assert before == want_before, f"the unrouted path answered {before!r}, expected {want_before!r}"

    patched = ag.update_gateway_response(
        restApiId=api_id, responseType="MISSING_AUTHENTICATION_TOKEN",
        patchOperations=[{"op": "replace", "path": "/statusCode", "value": "410"}],
    )
    stored = ag.get_gateway_response(restApiId=api_id, responseType="MISSING_AUTHENTICATION_TOKEN")
    for label, view in (("UpdateGatewayResponse", patched), ("GetGatewayResponse", stored)):
        got = (view.get("statusCode"), view.get("responseParameters"),
               view.get("responseTemplates"), view.get("defaultResponse"))
        want = ("410", {_HEADER_PARAM: _HEADER_VALUE}, {"application/json": _TEMPLATE}, False)
        assert got == want, f"{label} after the statusCode patch shows {got!r}, expected {want!r}"

    ag.create_deployment(restApiId=api_id, stageName="edge")
    after = _shape(_until_status(ctx, unrouted, 410))
    want_after = (410, "kept-across-patch", {"reason": "no-such-route"})
    assert after == want_after, (
        f"after redeploying, the unrouted path answered {after!r}, expected {want_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
