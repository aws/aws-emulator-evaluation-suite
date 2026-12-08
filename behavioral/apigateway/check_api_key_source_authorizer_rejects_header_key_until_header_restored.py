"""api-key-source-authorizer-rejects-header-key-until-header-restored."""
from __future__ import annotations

import hashlib
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-source-authorizer-rejects-header-key-until-header-restored"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_STAGE = "metered"
_BODY = '{"served": "metered-mock"}'
_FORBIDDEN = {"message": "Forbidden"}


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the runner's own trust choice
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _get(url: str, verify, key: str | None) -> tuple[int, str]:
    headers = {"x-api-key": key} if key else {}
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, context=_tls(verify), timeout=30) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def _until(url: str, verify, key: str | None, want: int, budget_s: float = 240.0):
    """GET until the stage answers ``want``: key associations and redeploys reach it eventually."""
    deadline = time.monotonic() + budget_s
    while True:
        status, text = _get(url, verify, key)
        if status == want or time.monotonic() > deadline:
            return status, text
        time.sleep(2)


def _undo(delete, missing: str = "NotFoundException"):
    def run_delete() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_delete


def _drop_plan(apigw, plan_id: str, api_id: str) -> None:
    """A usage plan is deleted only once no API stage is attached to it."""
    apigw.update_usage_plan(
        usagePlanId=plan_id,
        patchOperations=[{"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}],
    )
    apigw.delete_usage_plan(usagePlanId=plan_id)


def _set_source(apigw, api_id: str, source: str) -> str:
    apigw.update_rest_api(
        restApiId=api_id,
        patchOperations=[{"op": "replace", "path": "/apiKeySource", "value": source}],
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    return apigw.get_rest_api(restApiId=api_id).get("apiKeySource")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With apiKeySource switched to AUTHORIZER, a method requiring an API key refuses a request
    carrying a valid x-api-key header with 403; switching back to HEADER admits it again.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-key-source.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-keysrc-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_undo(lambda: apigw.delete_rest_api(restApiId=api_id)))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="report")["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="NONE",
        apiKeyRequired=True,
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _BODY},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    assert apigw.get_rest_api(restApiId=api_id).get("apiKeySource") == "HEADER", (
        "a new REST API does not default apiKeySource to HEADER"
    )

    plan_id = apigw.create_usage_plan(
        name=ctx.unique_name("sim2real-keysrc-plan-"),
        apiStages=[{"apiId": api_id, "stage": _STAGE}],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_undo(lambda: _drop_plan(apigw, plan_id, api_id)))
    key_value = hashlib.sha256(api_id.encode() + plan_id.encode()).hexdigest()[:32]
    key_id = apigw.create_api_key(
        name=ctx.unique_name("sim2real-keysrc-key-"), value=key_value, enabled=True,
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_undo(lambda: apigw.delete_api_key(apiKey=key_id)))
    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")

    url = f"{ctx.api_url(api_id, _STAGE)}/report"
    admitted = _until(url, ctx.http_verify, key_value, 200)
    assert admitted == (200, _BODY), f"under HEADER the valid key was answered {admitted!r}"
    keyless = _get(url, ctx.http_verify, None)
    assert keyless[0] == 403, f"under HEADER a request with no key was answered {keyless!r}"

    source = _set_source(apigw, api_id, "AUTHORIZER")
    assert source == "AUTHORIZER", f"GetRestApi reports apiKeySource {source!r} after the patch"
    refused = _until(url, ctx.http_verify, key_value, 403)
    assert refused[0] == 403, f"under AUTHORIZER the header key was answered {refused!r}"
    assert refused[1] and json.loads(refused[1]) == _FORBIDDEN, (
        f"under AUTHORIZER the refusal body was {refused[1]!r}"
    )

    source = _set_source(apigw, api_id, "HEADER")
    assert source == "HEADER", f"GetRestApi reports apiKeySource {source!r} after restoring"
    restored = _until(url, ctx.http_verify, key_value, 200)
    assert restored == (200, _BODY), f"back under HEADER the same key was answered {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
