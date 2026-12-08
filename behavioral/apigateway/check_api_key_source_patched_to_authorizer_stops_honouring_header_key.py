"""api-key-source-patched-to-authorizer-stops-honouring-header-key."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "api-key-source-patched-to-authorizer-stops-honouring-header-key"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_FORBIDDEN = '{"message":"Forbidden"}'
_OK = '{"served": "yes"}'


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi, waiting out its per-account rate limit with a bounded backoff."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 30))


def _drop_plan(apigw, plan_id: str, api_id: str) -> None:
    """Detach the plan's stage, which DeleteUsagePlan requires, then delete the plan."""
    apigw.update_usage_plan(
        usagePlanId=plan_id,
        patchOperations=[{"op": "remove", "path": "/apiStages", "value": f"{api_id}:live"}],
    )
    apigw.delete_usage_plan(usagePlanId=plan_id)


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: True, False or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _get(ctx, url: str, key: str | None) -> tuple:
    """GET ``url``, with ``key`` in x-api-key when given; (status, body text)."""
    req = urllib.request.Request(url, headers={"x-api-key": key} if key else {})
    kw = {"context": _tls(ctx.http_verify)} if url.startswith("https") else {}
    try:
        with urllib.request.urlopen(req, timeout=20, **kw) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _until(probe, want: tuple, budget_s: float = 90.0) -> tuple:
    """Re-read ``probe()`` until it returns ``want`` or the budget ends; the last answer."""
    deadline = time.monotonic() + budget_s
    seen = probe()
    while seen != want and time.monotonic() < deadline:
        time.sleep(2)
        seen = probe()
    return seen


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """Patching apiKeySource from HEADER to AUTHORIZER makes a key-required method refuse a valid
    x-api-key with 403; patching it back to HEADER admits the same key again.
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-keysrc-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "api-key-source-patch"},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    assert apigw.get_rest_api(restApiId=api_id).get("apiKeySource") == "HEADER", (
        f"a new REST API reports apiKeySource "
        f"{apigw.get_rest_api(restApiId=api_id).get('apiKeySource')!r}, expected 'HEADER'"
    )

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="metered")["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="NONE",
        apiKeyRequired=True,
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _OK},
    )
    apigw.create_stage(
        restApiId=api_id, stageName="live",
        deploymentId=apigw.create_deployment(restApiId=api_id)["id"],
    )

    plan_id = apigw.create_usage_plan(
        name=ctx.unique_name("sim2real-keysrc-plan-"),
        apiStages=[{"apiId": api_id, "stage": "live"}],
        tags={"sim2real": "api-key-source-patch"},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: _drop_plan(apigw, plan_id, api_id), "NotFoundException"))
    value = uuid.uuid4().hex + uuid.uuid4().hex[:8]
    key_id = apigw.create_api_key(
        name=ctx.unique_name("sim2real-keysrc-key-"), enabled=True, value=value,
        tags={"sim2real": "api-key-source-patch"},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=key_id), "NotFoundException"))
    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")

    url = ctx.api_url(api_id, "live") + "/metered"
    admitted = _until(lambda: _get(ctx, url, value), (200, _OK))
    assert admitted == (200, _OK), f"with apiKeySource HEADER the plan's key got {admitted!r}"
    keyless = _get(ctx, url, None)
    assert keyless == (403, _FORBIDDEN), f"with no x-api-key the method answered {keyless!r}"

    def set_source(source: str) -> None:
        patched = apigw.update_rest_api(
            restApiId=api_id,
            patchOperations=[{"op": "replace", "path": "/apiKeySource", "value": source}],
        )
        assert patched.get("apiKeySource") == source, (
            f"UpdateRestApi to {source!r} answered {patched.get('apiKeySource')!r}"
        )
        read = apigw.get_rest_api(restApiId=api_id).get("apiKeySource")
        assert read == source, f"GetRestApi after patching to {source!r} reads {read!r}"
        apigw.create_deployment(restApiId=api_id, stageName="live")

    set_source("AUTHORIZER")
    ignored = _until(lambda: _get(ctx, url, value), (403, _FORBIDDEN))
    assert ignored == (403, _FORBIDDEN), (
        f"with apiKeySource AUTHORIZER and no authorizer, the x-api-key request got {ignored!r}"
    )

    set_source("HEADER")
    restored = _until(lambda: _get(ctx, url, value), (200, _OK))
    assert restored == (200, _OK), f"back on apiKeySource HEADER the same key got {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
