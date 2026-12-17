"""response-override-status-serves-a-code-the-method-never-declared."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-override-status-serves-a-code-the-method-never-declared"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_OVERRIDE = (
    "#set($lane = $input.params('lane'))\n"
    "#if($lane == \"slow\")\n"
    "#set($context.responseOverride.status = 418)\n"
    "#end\n"
    '{"lane": "$lane"}'
)


def _ignore_absent(undo, *absent_codes):
    """Return a cleanup that raises every error except the listed not-found codes."""

    def _exec():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _exec


def _purge_api(apigw, api_id):
    """DeleteRestApi is rate limited per account; back off on that refusal, 8 tries at most."""
    nap = 2.0
    for _ in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException":
                raise
        time.sleep(nap)
        nap = min(nap * 2, 30.0)
    raise AssertionError("DeleteRestApi did not succeed in 8 attempts")


def _call(ctx, url, lane):
    resp = requests.get(url, params={"lane": lane}, timeout=20, verify=ctx.http_verify,
                        headers={"Content-Type": "application/json"})
    try:
        body = resp.json()
    except ValueError:
        body = None
    return resp.status_code, body, resp.headers.get("X-Lane-Source"), resp.text[:300]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$context.responseOverride.status serves 418 though the method declares only 200, keeping
    the body and header the 200 integration response mapped; a request that skips it gets 200.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-override-request-response-parameters.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-ovr418-"), description="sim2real undeclared override",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _purge_api(apigw, api_id))
    head = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    lane_res = apigw.create_resource(restApiId=api_id, parentId=head, pathPart="lane")["id"]
    apigw.put_method(restApiId=api_id, resourceId=lane_res, httpMethod="GET",
                     authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=lane_res, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=lane_res, httpMethod="GET",
                              statusCode="200",
                              responseParameters={"method.response.header.X-Lane-Source": False})
    apigw.put_integration_response(
        restApiId=api_id, resourceId=lane_res, httpMethod="GET", statusCode="200",
        selectionPattern="",
        responseParameters={"method.response.header.X-Lane-Source": "'mapped'"},
        responseTemplates={"application/json": _OVERRIDE},
    )
    declared = apigw.get_method(restApiId=api_id, resourceId=lane_res, httpMethod="GET")
    assert set(declared.get("methodResponses", {})) == {"200"}, (
        f"the method must declare only 200; got {sorted(declared.get('methodResponses', {}))!r}"
    )
    stage = "lanes"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_ignore_absent(
        lambda: apigw.delete_stage(restApiId=api_id, stageName=stage), "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/lane"

    # The stage can answer 403 or 404 until the deployment reaches it.
    cutoff = time.monotonic() + 150
    while True:
        fast = _call(ctx, url, "fast")
        if isinstance(fast[1], dict) and "lane" in fast[1]:
            break
        if time.monotonic() > cutoff:
            raise AssertionError(f"stage never served the mock; last {fast[0]}: {fast[3]!r}")
        time.sleep(2)
    assert fast[:3] == (200, {"lane": "fast"}, "mapped"), (
        f"without the override the declared 200, its body and its header apply; got {fast!r}"
    )

    slow = _call(ctx, url, "slow")
    assert slow[0] == 418, f"the override must serve the undeclared 418; got {slow!r}"
    assert slow[1] == {"lane": "slow"}, f"the 418 must carry the rendered body; got {slow!r}"
    assert slow[2] == "mapped", (
        f"the 418 must keep the header the 200 integration response mapped; got {slow!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
