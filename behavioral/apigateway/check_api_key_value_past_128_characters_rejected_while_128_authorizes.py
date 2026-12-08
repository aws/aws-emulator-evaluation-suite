"""api-key-value-past-128-characters-rejected-while-128-authorizes."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-value-past-128-characters-rejected-while-128-authorizes"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_STAGE = "live"
_SERVED = '{"gate":"opened"}'


def _wait_cap(ctx, cap_s):
    """The longer of 5 s and ``cap_s``, kept 30 s inside what the runner still allows."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _drop_api(apigw, api_id):
    """DeleteRestApi is rate limited per account: a throttled delete backs off, a bounded number of times."""

    def undo():
        pause = 2.0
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
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return undo


def _drop_plan(apigw, plan_id, api_id):
    """A usage plan still naming a stage cannot be deleted, so the stage is detached first."""

    def undo():
        try:
            apigw.update_usage_plan(
                usagePlanId=plan_id,
                patchOperations=[
                    {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}
                ],
            )
            apigw.delete_usage_plan(usagePlanId=plan_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _drop_key(apigw, key_id):
    def undo():
        try:
            apigw.delete_api_key(apiKey=key_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _call_stage(ctx, url, key=None):
    """(status, body) of a GET on the stage, sending ``key`` as x-api-key when given."""
    headers = {"x-api-key": key} if key is not None else {}
    resp = requests.get(url, headers=headers, verify=ctx.http_verify, timeout=15)
    return resp.status_code, resp.text


def _key_refusal(ctx, apigw, **request):
    """(code, message) of a refused CreateApiKey; a key AWS stores anyway is queued for deletion, then fails the check."""
    try:
        made = apigw.create_api_key(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    ctx.on_cleanup(_drop_key(apigw, made["id"]))
    raise AssertionError(
        f"CreateApiKey was expected to be refused but stored a key with a "
        f"{len(made.get('value') or '')}-character value"
    )


def _keys_named(apigw, name):
    """Every API key whose name is exactly ``name``, across all pages of a name-scoped listing."""
    found = []
    for page in apigw.get_paginator("get_api_keys").paginate(nameQuery=name):
        found.extend(k for k in page.get("items", []) if k["name"] == name)
    return found


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A 129-character API key value is refused and stores nothing, and so is a 128-character value
    ending in a space, while the same value ending in '-' is stored verbatim; a 128-character value
    is kept verbatim and admits a request to a key-required method, and the refused value admits none.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-keyedge-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(
        restApiId=api_id, resourceId=root, httpMethod="GET",
        authorizationType="NONE", apiKeyRequired=True,
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _SERVED},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    plan_id = apigw.create_usage_plan(
        name=ctx.unique_name("sim2real-keyedge-plan-"),
        apiStages=[{"apiId": api_id, "stage": _STAGE}],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_plan(apigw, plan_id, api_id))

    # Key values are unique per account, so both values grow from a fresh alphanumeric seed.
    seed = "".join(ch for ch in ctx.unique_name("sim2realkey") if ch.isalnum())
    at_limit = seed + "q" * (128 - len(seed))
    past_limit = at_limit + "q"
    # Same length as the accepted value: one ends in a space, its neighbour in a non-alphanumeric '-'.
    trailing_space = at_limit[:-1] + " "
    dashed = at_limit[:-1] + "-"
    assert len(at_limit) == len(trailing_space) == len(dashed) == 128 and len(past_limit) == 129, (
        "the key values were mis-sized"
    )

    refused_name = ctx.unique_name("sim2real-keyedge-long-")
    got = _key_refusal(
        ctx, apigw, name=refused_name, value=past_limit, enabled=True, tags={"sim2real": CHECK},
    )
    expected = ("BadRequestException", "API Key value exceeds maximum size of 128 characters")
    assert got == expected, f"a 129-character key value answered {got!r}, expected {expected!r}"
    leaked = _keys_named(apigw, refused_name)
    assert leaked == [], f"the refused 129-character value still stored {len(leaked)} key(s)"

    space_name = ctx.unique_name("sim2real-keyedge-space-")
    got = _key_refusal(
        ctx, apigw, name=space_name, value=trailing_space, enabled=True, tags={"sim2real": CHECK},
    )
    expected = (
        "BadRequestException",
        "Invalid API Key value specified. Must not have leading or trailing space.",
    )
    assert got == expected, (
        f"a 128-character key value ending in a space answered {got!r}, expected {expected!r}"
    )
    leaked = _keys_named(apigw, space_name)
    assert leaked == [], f"the refused trailing-space value still stored {len(leaked)} key(s)"

    dashed_id = apigw.create_api_key(
        name=ctx.unique_name("sim2real-keyedge-dash-"), value=dashed, enabled=True,
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_key(apigw, dashed_id))
    stored_dashed = apigw.get_api_key(apiKey=dashed_id, includeValue=True).get("value")
    assert stored_dashed == dashed, (
        f"GetApiKey read back a {len(stored_dashed or '')}-character value for the key ending in '-', "
        "expected the 128-character value verbatim"
    )

    key_name = ctx.unique_name("sim2real-keyedge-ok-")
    created = apigw.create_api_key(
        name=key_name, value=at_limit, enabled=True, tags={"sim2real": CHECK},
    )
    key_id = created["id"]
    ctx.on_cleanup(_drop_key(apigw, key_id))
    assert created.get("value") == at_limit, (
        f"CreateApiKey echoed a {len(created.get('value') or '')}-character value, expected the 128 sent"
    )
    stored = apigw.get_api_key(apiKey=key_id, includeValue=True)
    assert stored.get("value") == at_limit and stored.get("enabled") is True, (
        f"GetApiKey read back a {len(stored.get('value') or '')}-character value with "
        f"enabled={stored.get('enabled')!r}, expected the 128-character value, enabled"
    )

    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")

    url = ctx.api_url(api_id, _STAGE)
    # A deployment and a key's plan association reach the stage asynchronously.
    deadline = time.monotonic() + _wait_cap(ctx, 240.0)
    while True:
        status, body = _call_stage(ctx, url, at_limit)
        if status == 200:
            break
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"the 128-character key was never admitted; the stage last answered {status} {body[:200]!r}"
            )
        time.sleep(2)
    assert body == _SERVED, f"the admitted request returned {body!r}, expected {_SERVED!r}"

    status, body = _call_stage(ctx, url, past_limit)
    try:
        message = json.loads(body).get("message")
    except ValueError:
        message = None
    assert (status, message) == (403, "Forbidden"), (
        f"the refused 129-character value as x-api-key got {status} {body[:200]!r}, expected 403 Forbidden"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
