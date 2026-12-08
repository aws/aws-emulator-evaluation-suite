"""default-header-api-key-rejected-after-key-source-switches-to-authorizer."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-header-api-key-rejected-after-key-source-switches-to-authorizer"
GROUP = "api-key-source"
SERVICES = ["apigateway"]

STAGE = "live"
FORBIDDEN = {"message": "Forbidden"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _signing_keys(ctx):
    """The run's own key pair, taken from the harness's subprocess environment."""
    env = ctx.subprocess_env()
    access, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert access and secret, "the harness environment held no key pair to sign stage calls with"
    return access, secret, env.get("AWS_SESSION_TOKEN")


def _call_stage(ctx, url, keys, api_key=None):
    """SigV4-sign a GET for execute-api, send it, and return (status, parsed JSON body or text)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    headers = {"Accept": "application/json"}
    if api_key is not None:
        headers["x-api-key"] = api_key
    signed = AWSRequest(method="GET", url=url, headers=headers)
    SigV4Auth(Credentials(*keys), "execute-api", ctx.region).add_auth(signed)
    resp = requests.get(url, headers=dict(signed.headers.items()), timeout=20, verify=ctx.http_verify)
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, resp.text


def _await(ctx, fn, done, what, budget_s=240.0, streak=5):
    """Repeat ``fn()`` until ``done`` holds for 5 results in a row; a new deployment or key
    binding reaches every edge of the stage lazily."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 60.0, 30.0))
    run_of, pause = 0, 1.0
    while True:
        result = fn()
        run_of = run_of + 1 if done(result) else 0
        if run_of >= streak:
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held {streak} times running; last {result!r}")
        pause = 1.0 if run_of else min(pause * 1.5, 8.0)
        time.sleep(pause)


def _redeploy(ag, api_id):
    """Point the stage at a fresh deployment so API-level settings reach it."""
    ag.create_deployment(restApiId=api_id, stageName=STAGE)


def _drop_plan(ag, plan_id):
    """Detach every API stage from the usage plan, which DeleteUsagePlan requires, then delete it."""
    stages = ag.get_usage_plan(usagePlanId=plan_id).get("apiStages", [])
    if stages:
        ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": f"{s['apiId']}:{s['stage']}"}
            for s in stages
        ])
    ag.delete_usage_plan(usagePlanId=plan_id)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST API created without apiKeySource reads keys from x-api-key; switched to AUTHORIZER
    with no authorizer, the same keyed request is refused 403 Forbidden, and HEADER restores it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-key-source.html
    """
    ag = ctx.client("apigateway")
    keys = _signing_keys(ctx)

    created = ag.create_rest_api(
        name=ctx.unique_name("keysrc-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"check": CHECK},
    )
    api_id = created["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))
    assert created.get("apiKeySource") == "HEADER", (
        f"CreateRestApi with no apiKeySource answered apiKeySource={created.get('apiKeySource')!r}, "
        "expected the default 'HEADER'"
    )
    stored = ag.get_rest_api(restApiId=api_id).get("apiKeySource")
    assert stored == "HEADER", f"GetRestApi reads apiKeySource={stored!r}, expected 'HEADER'"

    root = created["rootResourceId"]
    ag.put_method(
        restApiId=api_id, resourceId=root, httpMethod="GET",
        authorizationType="AWS_IAM", apiKeyRequired=True,
    )
    ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"served": "metered"}'},
    )
    _redeploy(ag, api_id)

    plan_id = ag.create_usage_plan(
        name=ctx.unique_name("keysrc-plan-"),
        apiStages=[{"apiId": api_id, "stage": STAGE}],
        tags={"check": CHECK},
    )["id"]
    ctx.on_cleanup(
        _teardown(lambda p=plan_id: _drop_plan(ag, p), "NotFoundException")
    )
    key = ag.create_api_key(
        name=ctx.unique_name("keysrc-key-"), enabled=True, tags={"check": CHECK}
    )
    key_id, key_value = key["id"], key["value"]
    ctx.on_cleanup(_teardown(lambda k=key_id: ag.delete_api_key(apiKey=k), "NotFoundException"))
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    ctx.on_cleanup(_teardown(
        lambda p=plan_id, k=key_id: ag.delete_usage_plan_key(usagePlanId=p, keyId=k),
        "NotFoundException",
    ))

    url = ctx.api_url(api_id, STAGE) + "/"

    def served(result):
        return result[0] == 200 and isinstance(result[1], dict) and result[1].get("served") == "metered"

    _await(
        ctx, lambda: _call_stage(ctx, url, keys, key_value), served,
        "the x-api-key request on the default HEADER source being served",
    )
    status, body = _call_stage(ctx, url, keys)
    assert (status, body) == (403, FORBIDDEN), (
        f"a request with no x-api-key answered {status!r} {body!r}, expected 403 {FORBIDDEN!r}"
    )

    ag.update_rest_api(
        restApiId=api_id,
        patchOperations=[{"op": "replace", "path": "/apiKeySource", "value": "AUTHORIZER"}],
    )
    stored = ag.get_rest_api(restApiId=api_id).get("apiKeySource")
    assert stored == "AUTHORIZER", f"after the patch GetRestApi reads apiKeySource={stored!r}"
    _redeploy(ag, api_id)

    status, body = _await(
        ctx, lambda: _call_stage(ctx, url, keys, key_value), lambda r: r[0] != 200,
        "the stage refusing the x-api-key request under the AUTHORIZER source",
    )
    assert (status, body) == (403, FORBIDDEN), (
        f"under AUTHORIZER the x-api-key request answered {status!r} {body!r}, "
        f"expected 403 {FORBIDDEN!r}"
    )
    still = ag.get_usage_plan_key(usagePlanId=plan_id, keyId=key_id)
    assert still.get("id") == key_id and still.get("type") == "API_KEY", (
        f"the key's usage plan binding changed under the refusal: type={still.get('type')!r}"
    )

    ag.update_rest_api(
        restApiId=api_id,
        patchOperations=[{"op": "replace", "path": "/apiKeySource", "value": "HEADER"}],
    )
    _redeploy(ag, api_id)
    status, body = _await(
        ctx, lambda: _call_stage(ctx, url, keys, key_value), served,
        "the x-api-key request being served again once the source is HEADER",
    )
    assert (status, body) == (200, {"served": "metered"}), (
        f"after restoring HEADER the keyed request answered {status!r} {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
