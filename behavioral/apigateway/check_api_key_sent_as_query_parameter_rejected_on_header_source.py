"""api-key-sent-as-query-parameter-rejected-on-header-source."""
from __future__ import annotations

import time
from urllib.parse import urlencode

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-sent-as-query-parameter-rejected-on-header-source"
GROUP = "api-key-source"
SERVICES = ["apigateway"]

STAGE = "edge"
FORBIDDEN = {"message": "Forbidden"}
SERVED = {"via": "header-key"}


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


def _remove_plan(ag, plan_id):
    """DeleteUsagePlan refuses a plan with API stages, so detach them first."""
    stages = ag.get_usage_plan(usagePlanId=plan_id).get("apiStages", [])
    if stages:
        ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": f"{s['apiId']}:{s['stage']}"}
            for s in stages
        ])
    ag.delete_usage_plan(usagePlanId=plan_id)


def _run_keys(ctx):
    """The run's own credentials, read from the harness's subprocess environment."""
    env = ctx.subprocess_env()
    access, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert access and secret, "the harness environment held no key pair to sign stage calls with"
    return access, secret, env.get("AWS_SESSION_TOKEN")


def _signed_get(ctx, url, creds, headers=None):
    """GET ``url`` (query included in the signature) as execute-api; return (status, body)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    req = AWSRequest(method="GET", url=url, headers={"Accept": "application/json", **(headers or {})})
    SigV4Auth(Credentials(*creds), "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=20, verify=ctx.http_verify)
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, resp.text


def _wait_served(ctx, call, budget_s=240.0, streak=5):
    """Repeat ``call()`` until it is served 5 times running; a new key binding reaches every edge
    of the stage lazily."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 60.0, 30.0))
    run_of, pause = 0, 1.0
    while True:
        answer = call()
        run_of = run_of + 1 if answer == (200, SERVED) else 0
        if run_of >= streak:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"the header-keyed request was not served {streak} times running; last {answer!r}")
        pause = 1.0 if run_of else min(pause * 1.5, 8.0)
        time.sleep(pause)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """With the HEADER key source, a planned API key is honoured only in x-api-key: the same key
    as an api_key or x-api-key query parameter is refused 403 Forbidden.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-key-source.html
    """
    ag = ctx.client("apigateway")
    creds = _run_keys(ctx)

    api = ag.create_rest_api(
        name=ctx.unique_name("querykey-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        apiKeySource="HEADER",
        tags={"check": CHECK},
    )
    api_id, root = api["id"], api["rootResourceId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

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
        responseTemplates={"application/json": '{"via": "header-key"}'},
    )
    ag.create_deployment(restApiId=api_id, stageName=STAGE)

    plan_id = ag.create_usage_plan(
        name=ctx.unique_name("querykey-plan-"),
        apiStages=[{"apiId": api_id, "stage": STAGE}],
        tags={"check": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda p=plan_id: _remove_plan(ag, p), "NotFoundException"))
    key = ag.create_api_key(
        name=ctx.unique_name("querykey-key-"), enabled=True, tags={"check": CHECK}
    )
    key_id, key_value = key["id"], key["value"]
    ctx.on_cleanup(_teardown(lambda k=key_id: ag.delete_api_key(apiKey=k), "NotFoundException"))
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    ctx.on_cleanup(_teardown(
        lambda p=plan_id, k=key_id: ag.delete_usage_plan_key(usagePlanId=p, keyId=k),
        "NotFoundException",
    ))

    base = ctx.api_url(api_id, STAGE) + "/"
    _wait_served(ctx, lambda: _signed_get(ctx, base, creds, {"x-api-key": key_value}))

    for param in ("api_key", "x-api-key"):
        got = _signed_get(ctx, base + "?" + urlencode({param: key_value}), creds)
        assert got == (403, FORBIDDEN), (
            f"the planned key as query parameter {param!r} answered {got!r}, "
            f"expected (403, {FORBIDDEN!r})"
        )

    got = _wait_served(ctx, lambda: _signed_get(ctx, base, creds, {"x-api-key": key_value}))
    assert got == (200, SERVED), f"the header-keyed request beside the refusals answered {got!r}"
    assert ag.get_api_key(apiKey=key_id)["enabled"] is True, "the key was disabled by the refusals"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
