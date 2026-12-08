"""api-key-value-below-twenty-chars-rejected-while-twenty-char-key-opens-stage."""
from __future__ import annotations

import json
import time
import uuid

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-value-below-twenty-chars-rejected-while-twenty-char-key-opens-stage"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_FORBIDDEN = {"message": "Forbidden"}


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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _get(ctx, url, key=None):
    """One GET to the stage; ``(status, body text)``."""
    headers = {"Accept": "application/json"}
    if key is not None:
        headers["x-api-key"] = key
    resp = requests.get(url, headers=headers, timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _await_status(ctx, url, want, key=None, budget_s=300.0):
    """Re-send the GET until it answers ``want``; deployments and plan keys take effect lazily."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 60, 30))
    pause = 1.0
    while True:
        status, text = _get(ctx, url, key)
        if status == want:
            return text
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} never answered {want}; last was {status} {text[:200]!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _keyed_mock_root(ag, api_id):
    """A GET on the root resource that requires an API key and answers a fixed MOCK body."""
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                  authorizationType="NONE", apiKeyRequired=True)
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": '{"gate":"passed"}'})


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data", "plane:control")
def run(ctx) -> None:
    """A 19-character API key value is refused and never stored, while a 20-character value is the
    shortest key that, once in the stage's usage plan, lets a key-required method through.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-keylen-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    _keyed_mock_root(ag, api_id)
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="live", deploymentId=deployment,
                    tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="live"),
                             "NotFoundException"))

    plan_id = ag.create_usage_plan(name=ctx.unique_name("sim2real-keylen-plan-"),
                                   apiStages=[{"apiId": api_id, "stage": "live"}],
                                   tags={"sim2real": CHECK})["id"]

    def _drop_plan(pid=plan_id):
        ag.update_usage_plan(usagePlanId=pid, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": f"{api_id}:live"}])
        ag.delete_usage_plan(usagePlanId=pid)

    ctx.on_cleanup(_teardown(_drop_plan, "NotFoundException"))

    url = ctx.rest_api_url(api_id, "live")

    value = uuid.uuid4().hex[:20]
    short_value = value[:19]
    short_name = ctx.unique_name("sim2real-keylen-short-")

    def _create_short():
        made = ag.create_api_key(name=short_name, value=short_value, enabled=True,
                                 tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda kid=made["id"]: ag.delete_api_key(apiKey=kid),
                                 "NotFoundException"))
        return made

    got = _refusal(_create_short)
    want = ("BadRequestException", "API Key value should be at least 20 characters")
    assert got == want, f"creating a key with a 19-character value gave {got!r}, expected {want!r}"
    listed = ag.get_api_keys(nameQuery=short_name, includeValues=True)["items"]
    assert [k for k in listed if k["name"] == short_name] == [], (
        f"the refused 19-character key was stored anyway: {len(listed)} key(s) carry its name"
    )

    made = ag.create_api_key(name=ctx.unique_name("sim2real-keylen-ok-"), value=value,
                             enabled=True, tags={"sim2real": CHECK})
    key_id = made["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_api_key(apiKey=key_id), "NotFoundException"))
    stored = ag.get_api_key(apiKey=key_id, includeValue=True)
    assert stored["value"] == value and len(stored["value"]) == 20, (
        f"the 20-character key reads back with a {len(stored.get('value', ''))}-character value"
    )
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")

    body = _await_status(ctx, url, 200, key=value)
    assert json.loads(body) == {"gate": "passed"}, (
        f"the 20-character key reached the method but the body was {body!r}"
    )
    status, text = _get(ctx, url)
    assert (status, json.loads(text)) == (403, _FORBIDDEN), (
        f"a keyless call to the key-required method answered {status} {text!r}, expected 403"
    )
    status, text = _get(ctx, url, key=short_value)
    assert (status, json.loads(text)) == (403, _FORBIDDEN), (
        f"the 19-character prefix of the admitted key answered {status} {text!r}, expected 403"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
