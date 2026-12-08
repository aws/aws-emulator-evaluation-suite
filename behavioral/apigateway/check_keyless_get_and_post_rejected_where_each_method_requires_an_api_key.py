"""keyless-get-and-post-rejected-where-each-method-requires-an-api-key."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "keyless-get-and-post-rejected-where-each-method-requires-an-api-key"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_STAGE = "live"
_KEYED = ("GET", "POST")
_OPEN = "PUT"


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


def _drop_plan(ag, plan_id: str, api_id: str) -> None:
    """Detach the plan's stage, which DeleteUsagePlan requires, then delete the plan."""
    ag.update_usage_plan(
        usagePlanId=plan_id,
        patchOperations=[{"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}],
    )
    ag.delete_usage_plan(usagePlanId=plan_id)


def _mock_method(ag, api_id: str, resource_id: str, verb: str, key_required: bool) -> None:
    """A MOCK method answering 200 with a body naming its own verb."""
    ag.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb,
        authorizationType="NONE", apiKeyRequired=key_required,
    )
    ag.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, statusCode="200",
    )
    ag.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, statusCode="200",
        responseTemplates={"application/json": json.dumps({"served": verb})},
    )


def _send(ctx, url: str, verb: str, key: str | None = None) -> tuple[int, str]:
    headers = {"Content-Type": "application/json"}
    if key is not None:
        headers["x-api-key"] = key
    resp = requests.request(verb, url, headers=headers, data="{}", timeout=15,
                            verify=ctx.http_verify)
    return resp.status_code, resp.text


def _until_served(ctx, url: str, verb: str, key: str | None = None) -> str:
    """Resend until the stage answers 200; a new API's host and a new key take a while to serve."""
    deadline = time.monotonic() + 150
    while True:
        try:
            status, text = _send(ctx, url, verb, key)
        except requests.exceptions.ConnectionError as exc:
            status, text = 0, f"no connection yet: {type(exc).__name__}"
        if status == 200:
            return text
        if time.monotonic() > deadline:
            raise AssertionError(f"{verb} never answered 200; last was {status}: {text[:200]!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """apiKeyRequired binds per method: on one resource a keyless GET and POST are refused 403
    while its key-free PUT is served, and the same GET and POST succeed with a usage-plan key.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-key-usage-plan-cfn.html
    """
    ag = ctx.client("apigateway")
    label = ctx.unique_name("sim2real-keyed-verbs-")

    api_id = ag.create_rest_api(
        name=label, endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    orders_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="orders")["id"]
    for verb in _KEYED:
        _mock_method(ag, api_id, orders_id, verb, True)
    _mock_method(ag, api_id, orders_id, _OPEN, False)

    for verb in (*_KEYED, _OPEN):
        wanted = verb in _KEYED
        stored = ag.get_method(restApiId=api_id, resourceId=orders_id, httpMethod=verb)
        assert stored.get("apiKeyRequired") is wanted, (
            f"{verb} stored apiKeyRequired={stored.get('apiKeyRequired')!r}, expected {wanted!r}"
        )

    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/orders"

    # The key-free method on the same resource is served without a key: the stage is live.
    open_body = _until_served(ctx, url, _OPEN)
    assert json.loads(open_body) == {"served": _OPEN}, f"keyless {_OPEN} body was {open_body!r}"

    for verb in _KEYED:
        status, text = _send(ctx, url, verb)
        assert status == 403, f"keyless {verb} answered {status}, expected 403: {text[:200]!r}"
        assert json.loads(text) == {"message": "Forbidden"}, (
            f"keyless {verb} body was {text[:200]!r}, expected {{'message': 'Forbidden'}}"
        )

    plan_id = ag.create_usage_plan(
        name=label, apiStages=[{"apiId": api_id, "stage": _STAGE}], tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda p=plan_id: _drop_plan(ag, p, api_id), "NotFoundException"))

    created = ag.create_api_key(name=label, enabled=True, tags={"sim2real": CHECK})
    key_id, key_value = created["id"], created["value"]
    ctx.on_cleanup(_teardown(lambda k=key_id: ag.delete_api_key(apiKey=k), "NotFoundException"))
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")

    for verb in _KEYED:
        body = _until_served(ctx, url, verb, key_value)
        assert json.loads(body) == {"served": verb}, f"keyed {verb} body was {body!r}"

    status, text = _send(ctx, url, _OPEN, key_value)
    assert status == 200 and json.loads(text) == {"served": _OPEN}, (
        f"{_OPEN} with a key answered {status}: {text[:200]!r}, expected 200 and its own body"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
