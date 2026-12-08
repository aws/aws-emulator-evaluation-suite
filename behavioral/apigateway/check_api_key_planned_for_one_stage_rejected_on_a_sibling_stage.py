"""api-key-planned-for-one-stage-rejected-on-a-sibling-stage."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-planned-for-one-stage-rejected-on-a-sibling-stage"
GROUP = "usage-plan-stage-scope"
SERVICES = ["apigateway"]

PLANNED, SIBLING = "alpha", "beta"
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


def _key_pair(ctx):
    """The run's own credentials, read from the harness's subprocess environment."""
    env = ctx.subprocess_env()
    access, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert access and secret, "the harness environment held no key pair to sign stage calls with"
    return access, secret, env.get("AWS_SESSION_TOKEN")


def _get(ctx, url, creds, api_key):
    """A SigV4-signed execute-api GET carrying ``api_key`` in x-api-key: (status, body)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    req = AWSRequest(
        method="GET", url=url, headers={"Accept": "application/json", "x-api-key": api_key}
    )
    SigV4Auth(Credentials(*creds), "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=20, verify=ctx.http_verify)
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, resp.text


def _until(ctx, call, ok, what, budget_s=240.0, streak=5):
    """Re-issue ``call()`` until ``ok`` holds 5 times running: stage and plan bindings reach
    every edge of the stage lazily."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 60.0, 30.0))
    run_of, pause = 0, 1.0
    while True:
        answer = call()
        run_of = run_of + 1 if ok(answer) else 0
        if run_of >= streak:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held {streak} times running; last {answer!r}")
        pause = 1.0 if run_of else min(pause * 1.5, 8.0)
        time.sleep(pause)


def _served_by(stage):
    def ok(answer):
        return answer[0] == 200 and isinstance(answer[1], dict) and answer[1].get("stage") == stage

    return ok


def _planned_stages(ag, plan_id, api_id):
    """Stage names of ``api_id`` that the usage plan currently covers."""
    stages = ag.get_usage_plan(usagePlanId=plan_id).get("apiStages", [])
    return sorted(s["stage"] for s in stages if s.get("apiId") == api_id)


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
    """An API key in a usage plan covering one stage is refused 403 Forbidden on a sibling stage of
    the same deployment, and is served there once the plan adds that stage.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html
    """
    ag = ctx.client("apigateway")
    creds = _key_pair(ctx)

    api = ag.create_rest_api(
        name=ctx.unique_name("planscope-"),
        endpointConfiguration={"types": ["REGIONAL"]},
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
        responseTemplates={"application/json": '{"stage": "$context.stage"}'},
    )
    deployment = ag.create_deployment(restApiId=api_id, stageName=PLANNED)["id"]
    ag.create_stage(restApiId=api_id, stageName=SIBLING, deploymentId=deployment)

    plan_id = ag.create_usage_plan(
        name=ctx.unique_name("planscope-plan-"),
        apiStages=[{"apiId": api_id, "stage": PLANNED}],
        tags={"check": CHECK},
    )["id"]
    ctx.on_cleanup(
        _teardown(lambda p=plan_id: _drop_plan(ag, p), "NotFoundException")
    )
    key = ag.create_api_key(
        name=ctx.unique_name("planscope-key-"), enabled=True, tags={"check": CHECK}
    )
    key_id, key_value = key["id"], key["value"]
    ctx.on_cleanup(_teardown(lambda k=key_id: ag.delete_api_key(apiKey=k), "NotFoundException"))
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    ctx.on_cleanup(_teardown(
        lambda p=plan_id, k=key_id: ag.delete_usage_plan_key(usagePlanId=p, keyId=k),
        "NotFoundException",
    ))

    planned_url = ctx.api_url(api_id, PLANNED) + "/"
    sibling_url = ctx.api_url(api_id, SIBLING) + "/"

    _until(
        ctx, lambda: _get(ctx, planned_url, creds, key_value), _served_by(PLANNED),
        f"the keyed request on the planned stage {PLANNED!r} being served",
    )
    covered = _planned_stages(ag, plan_id, api_id)
    assert covered == [PLANNED], f"the usage plan covers stages {covered!r}, expected [{PLANNED!r}]"

    status, body = _get(ctx, sibling_url, creds, key_value)
    assert (status, body) == (403, FORBIDDEN), (
        f"the same key on the unplanned stage {SIBLING!r} answered {status!r} {body!r}, "
        f"expected 403 {FORBIDDEN!r}"
    )
    status, body = _until(
        ctx, lambda: _get(ctx, planned_url, creds, key_value), _served_by(PLANNED),
        f"the planned stage {PLANNED!r} still serving the key beside the refusal",
    )
    assert status == 200 and body == {"stage": PLANNED}, (
        f"the planned stage stopped serving the key beside the refusal: {status!r} {body!r}"
    )

    ag.update_usage_plan(
        usagePlanId=plan_id,
        patchOperations=[{"op": "add", "path": "/apiStages", "value": f"{api_id}:{SIBLING}"}],
    )
    covered = _planned_stages(ag, plan_id, api_id)
    assert covered == sorted([PLANNED, SIBLING]), (
        f"after adding {SIBLING!r} the usage plan covers {covered!r}"
    )
    status, body = _until(
        ctx, lambda: _get(ctx, sibling_url, creds, key_value), _served_by(SIBLING),
        f"the keyed request on {SIBLING!r} being served once the plan covers it",
    )
    assert body == {"stage": SIBLING}, f"the sibling stage served {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
