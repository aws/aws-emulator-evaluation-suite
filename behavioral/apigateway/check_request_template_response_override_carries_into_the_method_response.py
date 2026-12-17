"""request-template-response-override-carries-into-the-method-response."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-response-override-carries-into-the-method-response"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_SET_OVERRIDE = (
    "#set($context.responseOverride.status = 418)\n"
    '#set($context.responseOverride.header.X-Lane = "overridden")\n'
)
_PLAIN_REQUEST = '{"statusCode": 200}'
_PLAIN_RESPONSE = '{"lane": "mapped"}'


def _gone_ok(delete, *missing: str):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _calm(call, attempts: int = 8):
    """call(), sent again with backoff only while the control plane throttles."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == attempts - 1:
                raise
            time.sleep(min(6.0, 0.5 * 2**n))


def _mock_get(ag, api: str, parent: str, part: str, request_tpl: str, response_tpl: str) -> None:
    """GET /part on MOCK with the given request template and a 200 integration response."""
    rid = _calm(lambda: ag.create_resource(restApiId=api, parentId=parent, pathPart=part))["id"]
    _calm(lambda: ag.put_method(
        restApiId=api, resourceId=rid, httpMethod="GET", authorizationType="NONE"))
    _calm(lambda: ag.put_integration(
        restApiId=api, resourceId=rid, httpMethod="GET", type="MOCK",
        passthroughBehavior="NEVER", requestTemplates={"application/json": request_tpl}))
    _calm(lambda: ag.put_method_response(
        restApiId=api, resourceId=rid, httpMethod="GET", statusCode="200"))
    _calm(lambda: ag.put_integration_response(
        restApiId=api, resourceId=rid, httpMethod="GET", statusCode="200",
        selectionPattern="", responseTemplates={"application/json": response_tpl}))


def _first_served(ctx, url: str, budget_s: float = 120.0) -> requests.Response:
    """GET url until the new stage routes it (anything but its 403 not-yet-routed answer)."""
    deadline = time.monotonic() + min(budget_s, max(10.0, (ctx.time_left() or 900.0) - 60))
    while True:
        resp = requests.get(url, headers={"Content-Type": "application/json"},
                            verify=ctx.http_verify, timeout=20)
        if resp.status_code != 403:
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(f"stage never routed {url}: last {resp.status_code} {resp.text[:200]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$context.responseOverride status and header set in an integration request template are served
    on the method response, as the same #set in the response template is, over the mapped 200.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-override-request-response-parameters.html
    """
    ag = ctx.client("apigateway")
    api = _calm(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-reqtpl-override-"),
        description="sim2real request template response override",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _calm(lambda: ag.delete_rest_api(restApiId=api)),
                            "NotFoundException"))
    root = next(i["id"] for i in ag.get_resources(restApiId=api)["items"] if i["path"] == "/")

    _mock_get(ag, api, root, "inrequest", _SET_OVERRIDE + _PLAIN_REQUEST, _PLAIN_RESPONSE)
    _mock_get(ag, api, root, "inresponse", _PLAIN_REQUEST, _SET_OVERRIDE + _PLAIN_RESPONSE)

    _calm(lambda: ag.create_deployment(restApiId=api, stageName="live"))
    ctx.on_cleanup(_gone_ok(
        lambda: _calm(lambda: ag.delete_stage(restApiId=api, stageName="live")),
        "NotFoundException"))
    base = ctx.rest_api_url(api, "live")

    control = _first_served(ctx, f"{base}/inresponse")
    assert control.status_code == 418, (
        f"a response-template override of status 418 must replace the mapped 200; got "
        f"{control.status_code} {control.text[:200]!r}"
    )
    assert control.headers.get("X-Lane") == "overridden", (
        f"a response-template header override must be served; headers were {dict(control.headers)!r}"
    )

    got = _first_served(ctx, f"{base}/inrequest")
    assert got.status_code == 418, (
        f"responseOverride.status set in the request template must reach the method response as "
        f"418; got {got.status_code} {got.text[:200]!r}"
    )
    assert got.json() == {"lane": "mapped"}, (
        f"the integration response template must still render the body; got {got.text[:200]!r}"
    )
    assert got.headers.get("X-Lane") == "overridden", (
        f"responseOverride.header set in the request template must be served; headers were "
        f"{dict(got.headers)!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
