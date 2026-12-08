"""put-method-without-api-key-required-serves-keyless-calls-on-a-metered-stage."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-method-without-api-key-required-serves-keyless-calls-on-a-metered-stage"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_TAG = {"sim2real": "put-method-key-required-default"}


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _gone_ok(undo, *missing: str):
    """Cleanup that treats only ``missing`` codes as already deleted; anything else raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if _code(exc) not in missing:
                raise

    return go


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account: back off on a throttle, at most 8 tries."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            if _code(exc) == "NotFoundException":
                return
            if _code(exc) != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _drop_plan(ag, plan_id: str, api_id: str, stage: str) -> None:
    """A usage plan is deleted only once its API stage is detached."""
    ag.update_usage_plan(
        usagePlanId=plan_id,
        patchOperations=[{"op": "remove", "path": "/apiStages", "value": f"{api_id}:{stage}"}],
    )
    ag.delete_usage_plan(usagePlanId=plan_id)


def _fetch(url: str, headers: dict, verify) -> tuple:
    """(status, body) of a GET, or (None, reason) while the new stage host does not answer yet."""
    try:
        r = requests.get(url, headers=headers, timeout=15, verify=verify)
    except requests.exceptions.ConnectionError as exc:
        return None, f"connection error: {exc}"
    return r.status_code, r.text


def _wait_for(ctx, probe, accept, what: str, budget_s: float = 120.0) -> tuple:
    """Poll ``probe`` until ``accept`` holds; raise naming the last answer when time runs out."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 30.0, 10.0))
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if accept(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {got!r} after {budget_s:.0f}s")
        time.sleep(2)


def _mock_get(ag, api_id: str, resource_id: str, marker: str, **method_args) -> dict:
    """A GET answered by a MOCK integration with body {"route": marker}; returns PutMethod's answer."""
    put = ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                        authorizationType="NONE", **method_args)
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": json.dumps({"route": marker})})
    return put


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A method put without apiKeyRequired reads back false and, on a stage bound to a usage plan,
    serves a call carrying no key, while its twin put with apiKeyRequired=true refuses that call.
    """
    ag = ctx.client("apigateway")
    stage = "metered"

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-keyreq-"),
                                endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG)["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = next(i["id"] for i in ag.get_resources(restApiId=api_id)["items"] if i["path"] == "/")
    open_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="open")["id"]
    gated_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="gated")["id"]

    put_open = _mock_get(ag, api_id, open_id, "open")
    assert put_open.get("apiKeyRequired") is False, (
        f"PutMethod without apiKeyRequired answered apiKeyRequired={put_open.get('apiKeyRequired')!r}, "
        f"expected False"
    )
    put_gated = _mock_get(ag, api_id, gated_id, "gated", apiKeyRequired=True)
    assert put_gated.get("apiKeyRequired") is True, (
        f"PutMethod with apiKeyRequired=true answered {put_gated.get('apiKeyRequired')!r}"
    )
    read_open = ag.get_method(restApiId=api_id, resourceId=open_id, httpMethod="GET")
    assert read_open.get("apiKeyRequired") is False, (
        f"GetMethod of the method put without apiKeyRequired reads {read_open.get('apiKeyRequired')!r}, "
        f"expected False"
    )

    ag.create_deployment(restApiId=api_id, stageName=stage)
    plan_id = ag.create_usage_plan(name=ctx.unique_name("sim2real-keyreq-plan-"),
                                   apiStages=[{"apiId": api_id, "stage": stage}], tags=_TAG)["id"]
    ctx.on_cleanup(_gone_ok(lambda p=plan_id: _drop_plan(ag, p, api_id, stage), "NotFoundException"))
    key = ag.create_api_key(name=ctx.unique_name("sim2real-keyreq-key-"), enabled=True, tags=_TAG)
    key_id, key_value = key["id"], key["value"]
    ctx.on_cleanup(_gone_ok(lambda k=key_id: ag.delete_api_key(apiKey=k), "NotFoundException"))
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    ctx.on_cleanup(_gone_ok(lambda p=plan_id, k=key_id: ag.delete_usage_plan_key(usagePlanId=p, keyId=k),
                            "NotFoundException"))

    base = ctx.rest_api_url(api_id, stage)
    # The plan takes effect asynchronously: the keyed call to the gated twin proves it is live.
    _, gated_body = _wait_for(
        ctx, lambda: _fetch(f"{base}/gated", {"x-api-key": key_value}, ctx.http_verify),
        lambda r: r[0] == 200, "keyed GET /gated to be served",
    )
    assert json.loads(gated_body) == {"route": "gated"}, f"keyed GET /gated served {gated_body[:200]!r}"

    g_status, g_body = _fetch(f"{base}/gated", {}, ctx.http_verify)
    assert (g_status, json.loads(g_body)) == (403, {"message": "Forbidden"}), (
        f"keyless GET /gated answered {g_status} {g_body[:200]!r}, expected 403 Forbidden"
    )

    o_status, o_body = _fetch(f"{base}/open", {}, ctx.http_verify)
    assert (o_status, json.loads(o_body)) == (200, {"route": "open"}), (
        f"keyless GET /open, whose method was put without apiKeyRequired, answered {o_status} "
        f"{o_body[:200]!r}, expected 200 {{'route': 'open'}}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
