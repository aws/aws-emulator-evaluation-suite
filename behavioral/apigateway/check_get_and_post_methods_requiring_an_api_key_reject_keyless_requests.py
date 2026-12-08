"""get-and-post-methods-requiring-an-api-key-reject-keyless-requests."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-and-post-methods-requiring-an-api-key-reject-keyless-requests"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_TAG = {"sim2real": "get-and-post-methods-requiring-an-api-key-reject-keyless-requests"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _mock_method(apigw, api_id: str, resource_id: str, verb: str, key_required: bool) -> None:
    """A MOCK-backed method whose 200 body names the verb that served it."""
    apigw.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb,
        authorizationType="NONE", apiKeyRequired=key_required,
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, statusCode="200",
    )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, statusCode="200",
        responseTemplates={"application/json": json.dumps({"servedBy": verb})},
    )


def _send(ctx, verb: str, url: str, key: str | None) -> tuple[int, dict, str]:
    headers = {"Content-Type": "application/json"}
    if key is not None:
        headers["x-api-key"] = key
    resp = requests.request(
        verb, url, headers=headers, data="{}" if verb != "GET" else None,
        timeout=15, verify=ctx.http_verify,
    )
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.text


def _await_status(ctx, verb: str, url: str, key: str | None, want: int, budget_s: float = 120.0):
    """Send until the stage answers ``want`` (deployment and key association settle), else raise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _send(ctx, verb, url, key)
        if got[0] == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{verb} {url} never answered {want}; last {got[0]}: {got[2][:200]!r}")
        time.sleep(2)


def _detach_then_delete_plan(apigw, plan_id: str, api_id: str, stage: str) -> None:
    """A usage plan that still lists an API stage is refused deletion, so remove the stage first."""
    apigw.update_usage_plan(
        usagePlanId=plan_id,
        patchOperations=[{"op": "remove", "path": "/apiStages", "value": f"{api_id}:{stage}"}],
    )
    apigw.delete_usage_plan(usagePlanId=plan_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GET and POST methods marked apiKeyRequired answer a keyless request 403 Forbidden while a
    keyless sibling method on the same resource serves it; the same calls with a plan key succeed.
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-keyreq-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root_id = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    orders_id = apigw.create_resource(restApiId=api_id, parentId=root_id, pathPart="orders")["id"]
    _mock_method(apigw, api_id, orders_id, "GET", True)
    _mock_method(apigw, api_id, orders_id, "POST", True)
    _mock_method(apigw, api_id, orders_id, "PUT", False)

    stage = "live"
    apigw.create_deployment(restApiId=api_id, stageName=stage)

    plan_id = apigw.create_usage_plan(
        name=ctx.unique_name("sim2real-keyreq-plan-"),
        apiStages=[{"apiId": api_id, "stage": stage}], tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: _detach_then_delete_plan(apigw, plan_id, api_id, stage),
                             "NotFoundException"))
    key = apigw.create_api_key(name=ctx.unique_name("sim2real-keyreq-key-"), enabled=True, tags=_TAG)
    key_id, key_value = key["id"], key["value"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=key_id), "NotFoundException"))
    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_usage_plan_key(usagePlanId=plan_id, keyId=key_id), "NotFoundException"))

    stored = {verb: apigw.get_method(restApiId=api_id, resourceId=orders_id, httpMethod=verb)
              ["apiKeyRequired"] for verb in ("GET", "POST", "PUT")}
    assert stored == {"GET": True, "POST": True, "PUT": False}, f"stored apiKeyRequired {stored!r}"

    url = f"{ctx.rest_api_url(api_id, stage)}/orders"
    # The keyless sibling proves the stage is deployed and reachable without a key.
    _, _, control = _await_status(ctx, "PUT", url, None, 200)
    assert json.loads(control) == {"servedBy": "PUT"}, f"keyless PUT body {control!r}"

    for verb in ("GET", "POST"):
        status, headers, body = _send(ctx, verb, url, None)
        assert (status, json.loads(body)) == (403, {"message": "Forbidden"}), (
            f"keyless {verb}: expected 403 {{'message': 'Forbidden'}}, got {status} {body!r}"
        )
        assert headers.get("x-amzn-errortype") == "ForbiddenException", (
            f"keyless {verb}: x-amzn-ErrorType was {headers.get('x-amzn-errortype')!r}"
        )
        assert "servedBy" not in body, f"keyless {verb} reached the integration: {body!r}"

    for verb in ("GET", "POST"):
        _, _, body = _await_status(ctx, verb, url, key_value, 200)
        assert json.loads(body) == {"servedBy": verb}, f"keyed {verb} body {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
