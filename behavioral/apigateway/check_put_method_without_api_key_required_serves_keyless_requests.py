"""put-method-without-api-key-required-serves-keyless-requests."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-method-without-api-key-required-serves-keyless-requests"
GROUP = "api-keys"
SERVICES = ["apigateway"]

# A new stage can answer from its previous state for a short while after the deployment.
_STAGE_LIVE_WAIT_S = 120.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _throttled(fn, *, attempts: int = 8):
    """Call ``fn``, backing off on TooManyRequestsException up to ``attempts`` times."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(30.0, 2.0 * 2 ** attempt))
    raise AssertionError("unreachable")


def _settled(ctx, url: str, want: int) -> requests.Response:
    """The first answer for ``url`` carrying status ``want``, within the live-stage bound."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(_STAGE_LIVE_WAIT_S, (left - 30.0) if left else _STAGE_LIVE_WAIT_S)
    while True:
        resp = requests.get(url, verify=ctx.http_verify, timeout=15)
        if resp.status_code == want:
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url!r} never answered {want}; last status {resp.status_code} "
                f"body {resp.text[:200]!r}"
            )
        time.sleep(2.0)


def _mock_get(ag, api_id: str, resource_id: str, marker: str, **method_args) -> dict:
    """Put a GET with a MOCK integration answering ``marker``; returns PutMethod's response."""
    put = ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                        authorizationType="NONE", **method_args)
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": marker})
    return put


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A method put without apiKeyRequired reports false and serves a request carrying no API key,
    while its sibling put with apiKeyRequired true refuses that same keyless request with 403.
    """
    ag = ctx.client("apigateway")
    api = _throttled(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-keyless-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))
    api_id = api["id"]
    ctx.on_cleanup(_teardown(
        lambda: _throttled(lambda: ag.delete_rest_api(restApiId=api_id)), "NotFoundException"))
    root_id = api["rootResourceId"]

    open_res = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="open")["id"]
    keyed_res = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="keyed")["id"]

    open_put = _mock_get(ag, api_id, open_res, '{"served": "open"}')
    keyed_put = _mock_get(ag, api_id, keyed_res, '{"served": "keyed"}', apiKeyRequired=True)
    assert open_put["apiKeyRequired"] is False, (
        f"PutMethod without apiKeyRequired reported apiKeyRequired "
        f"{open_put.get('apiKeyRequired')!r}, expected False"
    )
    assert keyed_put["apiKeyRequired"] is True, (
        f"PutMethod with apiKeyRequired=True reported {keyed_put.get('apiKeyRequired')!r}"
    )
    stored = ag.get_method(restApiId=api_id, resourceId=open_res, httpMethod="GET")
    assert stored["apiKeyRequired"] is False, (
        f"GetMethod reports apiKeyRequired {stored.get('apiKeyRequired')!r} for the method put "
        f"without it, expected False"
    )

    _throttled(lambda: ag.create_deployment(restApiId=api_id, stageName="edge"))
    base = ctx.api_url(api_id, "edge")

    served = _settled(ctx, f"{base}/open", 200)
    assert served.json() == {"served": "open"}, (
        f"the keyless GET on the method without apiKeyRequired returned {served.text[:200]!r}"
    )
    refused = _settled(ctx, f"{base}/keyed", 403)
    assert refused.json() == {"message": "Forbidden"}, (
        f"the keyless GET on the apiKeyRequired method returned 403 with {refused.text[:200]!r}, "
        f"expected the Forbidden message"
    )
    assert refused.headers.get("x-amzn-ErrorType") == "ForbiddenException", (
        f"expected x-amzn-ErrorType 'ForbiddenException' on the keyless refusal, got "
        f"{refused.headers.get('x-amzn-ErrorType')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
