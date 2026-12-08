"""api-key-second-usage-plan-on-same-stage-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-second-usage-plan-on-same-stage-rejected"
GROUP = "usage-plans"
SERVICES = ["apigateway"]

_TAG = {"sim2real": "api-key-second-usage-plan-on-same-stage-rejected"}
_PAYLOAD = {"metered": True}
_SHORT_ID = re.compile(r"[a-z0-9]{6}")
_LONG_ID = re.compile(r"[a-z0-9]{10}")


def _backoff(fn, **kwargs):
    """Call fn(**kwargs), waiting out TooManyRequestsException for at most eight attempts."""
    pause = 1.0
    for attempt in range(8):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _teardown(undo):
    """A cleanup running undo() that treats only NotFoundException as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the association to be refused, but it succeeded: {result!r}")


def _plan_key_ids(ag, plan_id):
    pages = ag.get_paginator("get_usage_plan_keys").paginate(usagePlanId=plan_id)
    return {item["id"] for page in pages for item in page.get("items", [])}


def _plan(ctx, ag, api_id, stage):
    plan_id = _backoff(ag.create_usage_plan, name=ctx.unique_name("sim2real-perstage-"),
                       apiStages=[{"apiId": api_id, "stage": stage}], tags=_TAG)["id"]
    assert _SHORT_ID.fullmatch(plan_id), f"usage plan id has an unexpected shape ({len(plan_id)} chars)"
    ctx.on_cleanup(_teardown(lambda: _drop_plan(ag, plan_id, f"{api_id}:{stage}")))
    return plan_id


def _drop_plan(ag, plan_id, api_stage):
    """A plan still bound to a stage refuses DeleteUsagePlan, so the stage is detached first."""
    _backoff(ag.update_usage_plan, usagePlanId=plan_id,
             patchOperations=[{"op": "remove", "path": "/apiStages", "value": api_stage}])
    _backoff(ag.delete_usage_plan, usagePlanId=plan_id)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An API key already in one usage plan for a stage cannot join a second plan on that stage,
    yet joins a plan on another stage, and joins the second once it leaves the first.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html
    """
    ag = ctx.client("apigateway")
    api = _backoff(ag.create_rest_api, name=ctx.unique_name("sim2real-perstage-"),
                   endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG)
    api_id = api["id"]
    assert _LONG_ID.fullmatch(api_id), f"REST API id has an unexpected shape ({len(api_id)} chars)"
    ctx.on_cleanup(_teardown(lambda: _backoff(ag.delete_rest_api, restApiId=api_id)))

    res = _backoff(ag.create_resource, restApiId=api_id, parentId=api["rootResourceId"],
                   pathPart="metered")["id"]
    common = {"restApiId": api_id, "resourceId": res, "httpMethod": "GET"}
    _backoff(ag.put_method, authorizationType="NONE", apiKeyRequired=True, **common)
    _backoff(ag.put_integration, type="MOCK",
             requestTemplates={"application/json": '{"statusCode": 200}'}, **common)
    _backoff(ag.put_method_response, statusCode="200", **common)
    _backoff(ag.put_integration_response, statusCode="200",
             responseTemplates={"application/json": json.dumps(_PAYLOAD)}, **common)
    _backoff(ag.create_deployment, restApiId=api_id, stageName="alpha")
    _backoff(ag.create_deployment, restApiId=api_id, stageName="beta")

    first = _plan(ctx, ag, api_id, "alpha")
    second = _plan(ctx, ag, api_id, "alpha")
    other_stage = _plan(ctx, ag, api_id, "beta")

    key = _backoff(ag.create_api_key, name=ctx.unique_name("sim2real-perstage-"), enabled=True,
                   tags=_TAG)
    key_id = key["id"]
    assert _LONG_ID.fullmatch(key_id), f"API key id has an unexpected shape ({len(key_id)} chars)"
    ctx.on_cleanup(_teardown(lambda: _backoff(ag.delete_api_key, apiKey=key_id)))

    _backoff(ag.create_usage_plan_key, usagePlanId=first, keyId=key_id, keyType="API_KEY")
    assert _plan_key_ids(ag, first) == {key_id}, "the first plan does not list the key it accepted"

    code, message = _refusal(
        lambda: ag.create_usage_plan_key(usagePlanId=second, keyId=key_id, keyType="API_KEY"))
    # The message names the refused plan, the key and the API stage; each is replaced by its role.
    generic = message.replace(key_id, "<key>").replace(api_id, "<api>").replace(second, "<plan>")
    want = ("ConflictException", "Usage Plan <plan> cannot be added because API Key <key> "
            "cannot reference multiple Usage Plans with the same API Stage: <api>:alpha")
    assert (code, generic) == want, f"second plan on the same stage answered {(code, generic)!r}, expected {want!r}"
    assert _plan_key_ids(ag, second) == set(), "the refused plan lists the key anyway"

    _backoff(ag.create_usage_plan_key, usagePlanId=other_stage, keyId=key_id, keyType="API_KEY")
    assert _plan_key_ids(ag, other_stage) == {key_id}, "a plan on another stage did not take the key"

    url = ctx.api_url(api_id, "alpha") + "/metered"
    deadline = time.monotonic() + min(150.0, max(ctx.time_left() - 60.0, 10.0))
    while True:
        resp = requests.get(url, headers={"x-api-key": key["value"]}, verify=ctx.http_verify, timeout=15)
        if resp.status_code == 200:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the key never reached alpha through the first plan: {resp.status_code} "
                                 f"{resp.text[:300]!r}")
        time.sleep(2)
    assert resp.json() == _PAYLOAD, f"alpha served {resp.text[:300]!r} to the key"

    _backoff(ag.delete_usage_plan_key, usagePlanId=first, keyId=key_id)
    _backoff(ag.create_usage_plan_key, usagePlanId=second, keyId=key_id, keyType="API_KEY")
    assert _plan_key_ids(ag, second) == {key_id}, "the key did not join the second plan after leaving the first"
    assert _plan_key_ids(ag, first) == set(), "the first plan still lists the key it released"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
