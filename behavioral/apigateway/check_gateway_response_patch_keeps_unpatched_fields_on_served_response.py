"""gateway-response-patch-keeps-unpatched-fields-on-served-response."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-response-patch-keeps-unpatched-fields-on-served-response"
GROUP = "gateway-responses"
SERVICES = ["apigateway"]

_STAGE = "live"
_KIND = "MISSING_AUTHENTICATION_TOKEN"
_SHAPE = "gatewayresponse.header.x-shape"
_TINT = "gatewayresponse.header.x-tint"
_BODY = '{"reason":"no-route"}'


def _wait_cap(ctx, cap_s):
    """The longer of 5 s and ``cap_s``, kept 30 s inside what the runner still allows."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _drop_api(apigw, api_id):
    """DeleteRestApi is rate limited per account: a throttled delete backs off, a bounded number of times."""

    def undo():
        pause = 2.0
        for attempt in range(8):
            try:
                apigw.delete_rest_api(restApiId=api_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return undo


def _unrouted(ctx, url, done, what):
    """GET a path the API never defined until ``done(status, headers, body)`` holds."""
    deadline = time.monotonic() + _wait_cap(ctx, 180.0)
    while True:
        resp = requests.get(url, verify=ctx.http_verify, timeout=15)
        seen = (resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.text)
        if done(*seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never held; the stage last answered {seen[0]} {seen[2][:200]!r}")
        time.sleep(2)


def _summary(resp):
    return (resp.get("statusCode"), resp.get("responseParameters"), resp.get("responseTemplates"))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateGatewayResponse changes only the property its patch names: after adding one header the
    status code, the other header and the body template stay, and a redeployed stage serves all four.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_UpdateGatewayResponse.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/api/patch-operations.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-gwpatch-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )

    apigw.put_gateway_response(
        restApiId=api_id, responseType=_KIND, statusCode="404",
        responseParameters={_SHAPE: "'square'"},
        responseTemplates={"application/json": _BODY},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    url = ctx.api_url(api_id, _STAGE).rstrip("/") + "/nowhere"
    status, headers, body = _unrouted(
        ctx, url, lambda s, h, b: s == 404 and h.get("x-shape") == "square",
        "the first deployment serving the customized 404",
    )
    assert "x-tint" not in headers, (
        f"before the patch the unrouted path already carried x-tint={headers.get('x-tint')!r}"
    )
    assert body == _BODY, f"the first deployment served body {body!r}, expected {_BODY!r}"

    patched = apigw.update_gateway_response(
        restApiId=api_id, responseType=_KIND,
        patchOperations=[{"op": "add", "path": f"/responseParameters/{_TINT}", "value": "'teal'"}],
    )
    want = ("404", {_SHAPE: "'square'", _TINT: "'teal'"}, {"application/json": _BODY})
    assert _summary(patched) == want, (
        f"UpdateGatewayResponse answered {_summary(patched)!r}, expected {want!r}"
    )
    read = apigw.get_gateway_response(restApiId=api_id, responseType=_KIND)
    assert _summary(read) == want and read.get("defaultResponse") is False, (
        f"GetGatewayResponse read {_summary(read)!r} defaultResponse={read.get('defaultResponse')!r}, "
        f"expected {want!r} and a non-default response"
    )

    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    status, headers, body = _unrouted(
        ctx, url, lambda s, h, b: h.get("x-tint") == "teal",
        "the redeployed stage serving the added x-tint header",
    )
    served = (status, headers.get("x-shape"), body)
    assert served == (404, "square", _BODY), (
        f"after the patch the unrouted path served {served!r}, expected (404, 'square', {_BODY!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
