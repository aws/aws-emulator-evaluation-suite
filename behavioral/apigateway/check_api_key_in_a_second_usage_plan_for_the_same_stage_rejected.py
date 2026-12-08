"""api-key-in-a-second-usage-plan-for-the-same-stage-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-in-a-second-usage-plan-for-the-same-stage-rejected"
GROUP = "overly-permissive"
SERVICES = ["apigateway"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; back off on that refusal only, bounded."""
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 30))


def _drop_plan(ag, plan_id: str, stages: list[str]) -> None:
    """Detach the plan's stages, then delete the plan."""
    try:
        ag.update_usage_plan(
            usagePlanId=plan_id,
            patchOperations=[{"op": "remove", "path": "/apiStages", "value": s} for s in stages],
        )
        ag.delete_usage_plan(usagePlanId=plan_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _ssl_context(verify):
    """An SSLContext for ``ctx.http_verify``: True, False or a CA bundle path."""
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _get(ctx, url: str, key: str) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"x-api-key": key})
    kwargs = {"context": _ssl_context(ctx.http_verify)} if url.startswith("https") else {}
    try:
        with urllib.request.urlopen(req, timeout=30, **kwargs) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _served(ctx, url: str, key: str, marker: str, budget_s: float = 180.0) -> None:
    """Poll until the stage serves the mock body for ``key``; usage-plan keys apply asynchronously."""
    deadline = time.monotonic() + budget_s
    while True:
        status, body = _get(ctx, url, key)
        if status == 200 and body.strip() and json.loads(body).get("marker") == marker:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} was not served within {budget_s}s: {status} {body!r}")
        time.sleep(2)


def _plan_key_ids(ag, plan_id: str) -> set[str]:
    pages = ag.get_paginator("get_usage_plan_keys").paginate(usagePlanId=plan_id)
    return {k["id"] for page in pages for k in page.get("items", [])}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An API key may belong to only one usage plan per API stage: adding it to a second plan that
    covers a stage its first plan covers is refused, a plan on another stage accepts it, and the
    same add succeeds once the key leaves the first plan.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html
    """
    ag = ctx.client("apigateway")
    marker = ctx.unique_name("served-")

    api_id = ag.create_rest_api(
        name=ctx.unique_name("planstage-"),
        endpointConfiguration={"types": ["REGIONAL"]},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                  authorizationType="NONE", apiKeyRequired=True)
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps({"marker": marker})},
    )
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    for stage in ("east", "west"):
        ag.create_stage(restApiId=api_id, stageName=stage, deploymentId=deployment)
        ctx.on_cleanup(_teardown(lambda s=stage: ag.delete_stage(restApiId=api_id, stageName=s),
                                 "NotFoundException"))

    plans = {}
    for label, stage in (("first", "east"), ("second", "east"), ("other", "west")):
        plan_id = ag.create_usage_plan(
            name=ctx.unique_name(f"planstage-{label}-"),
            apiStages=[{"apiId": api_id, "stage": stage}],
        )["id"]
        ctx.on_cleanup(lambda p=plan_id, s=stage: _drop_plan(ag, p, [f"{api_id}:{s}"]))
        plans[label] = plan_id

    key = ag.create_api_key(name=ctx.unique_name("planstage-key-"), enabled=True)
    key_id, key_value = key["id"], key["value"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_api_key(apiKey=key_id), "NotFoundException"))

    def add(label: str):
        out = ag.create_usage_plan_key(usagePlanId=plans[label], keyId=key_id, keyType="API_KEY")
        ctx.on_cleanup(_teardown(
            lambda p=plans[label]: ag.delete_usage_plan_key(usagePlanId=p, keyId=key_id),
            "NotFoundException"))
        return out

    add("first")
    east = ctx.api_url(api_id, "east")
    west = ctx.api_url(api_id, "west")
    _served(ctx, east, key_value, marker)

    code, message = _refusal(lambda: ag.create_usage_plan_key(
        usagePlanId=plans["second"], keyId=key_id, keyType="API_KEY"))
    expected = (
        f"Usage Plan {plans['second']} cannot be added because API Key {key_id} cannot reference "
        f"multiple Usage Plans with the same API Stage: {api_id}:east"
    )
    assert (code, message) == ("ConflictException", expected), (
        f"adding the key to a second plan on the same stage gave {code!r}: {message!r}"
    )
    assert key_id not in _plan_key_ids(ag, plans["second"]), "the refused add still joined the plan"
    code, _ = _refusal(lambda: ag.get_usage_plan_key(usagePlanId=plans["second"], keyId=key_id))
    assert code == "NotFoundException", f"GetUsagePlanKey on the refused plan gave {code!r}"

    add("other")
    assert key_id in _plan_key_ids(ag, plans["other"]), "a plan on another stage did not take the key"
    _served(ctx, west, key_value, marker)

    ag.delete_usage_plan_key(usagePlanId=plans["first"], keyId=key_id)
    add("second")
    assert key_id in _plan_key_ids(ag, plans["second"]), (
        "once the key left the first plan, the second plan on the same stage still lacks it"
    )
    assert key_id not in _plan_key_ids(ag, plans["first"]), "the removed key still lists in its plan"
    _served(ctx, east, key_value, marker)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
