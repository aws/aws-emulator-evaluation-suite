"""import-api-keys-quoted-usage-plan-ids-admit-the-key-on-each-plan-stage."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-api-keys-quoted-usage-plan-ids-admit-the-key-on-each-plan-stage"
GROUP = "data-plane"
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


def _remove_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; retry that refusal only, with backoff."""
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


def _remove_plan(ag, plan_id: str, stage_ref: str) -> None:
    """A plan still bound to a stage is unbound first, then deleted."""
    try:
        ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": stage_ref}])
        ag.delete_usage_plan(usagePlanId=plan_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _tls(verify):
    """An SSLContext for ``ctx.http_verify``: True, False or a CA bundle path."""
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _call(ctx, url: str, key: str) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"x-api-key": key})
    extra = {"context": _tls(ctx.http_verify)} if url.startswith("https") else {}
    try:
        with urllib.request.urlopen(req, timeout=30, **extra) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def _await_status(ctx, url: str, key: str, want: int, budget_s: float = 180.0) -> str:
    """Poll the stage until it answers ``want`` for ``key``; key bindings apply asynchronously."""
    budget_s = _bounded(ctx, budget_s)
    deadline = time.monotonic() + budget_s
    while True:
        status, body = _call(ctx, url, key)
        if status == want:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} answered {status} {body!r}, never {want} in {budget_s:.0f}s")
        time.sleep(2)


def _members(ag, plan_id: str) -> dict[str, str]:
    pages = ag.get_paginator("get_usage_plan_keys").paginate(usagePlanId=plan_id)
    return {k["id"]: k["value"] for page in pages for k in page.get("items", [])}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A CSV row whose quoted UsagePlanIds lists two plans joins the imported key to both, so
    each plan's stage serves it, while a key imported into one plan only is still refused on the
    other plan's stage.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-key-file-format.html
    """
    ag = ctx.client("apigateway")
    stamp = ctx.unique_name("ok-")

    api_id = ag.create_rest_api(name=ctx.unique_name("csvplans-"),
                                endpointConfiguration={"types": ["REGIONAL"]})["id"]
    ctx.on_cleanup(lambda: _remove_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                  authorizationType="NONE", apiKeyRequired=True)
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": json.dumps({"s": stamp})})
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    plan_of = {}
    for stage in ("alpha", "beta"):
        ag.create_stage(restApiId=api_id, stageName=stage, deploymentId=deployment)
        ctx.on_cleanup(_teardown(lambda s=stage: ag.delete_stage(restApiId=api_id, stageName=s),
                                 "NotFoundException"))
        plan_id = ag.create_usage_plan(name=ctx.unique_name(f"csvplans-{stage}-"),
                                       apiStages=[{"apiId": api_id, "stage": stage}])["id"]
        ctx.on_cleanup(lambda p=plan_id, s=stage: _remove_plan(ag, p, f"{api_id}:{s}"))
        plan_of[stage] = plan_id

    both_value = f"both{uuid.uuid4().hex}"
    one_value = f"one{uuid.uuid4().hex}"
    csv_body = (
        "Name,Key,UsagePlanIds\n"
        f'{ctx.unique_name("csvplans-both-")},{both_value},"{plan_of["alpha"]},{plan_of["beta"]}"\n'
        f'{ctx.unique_name("csvplans-one-")},{one_value},{plan_of["alpha"]}\n'
    ).encode()
    result = ag.import_api_keys(body=csv_body, format="csv", failOnWarnings=True)
    ids = list(result.get("ids") or [])
    for key_id in ids:
        ctx.on_cleanup(_teardown(lambda k=key_id: ag.delete_api_key(apiKey=k), "NotFoundException"))
        for plan_id in plan_of.values():
            ctx.on_cleanup(_teardown(
                lambda p=plan_id, k=key_id: ag.delete_usage_plan_key(usagePlanId=p, keyId=k),
                "NotFoundException"))
    assert len(ids) == 2 and result.get("warnings", []) == [], (
        f"the two-row import returned {len(ids)} id(s) and warnings {result.get('warnings')!r}"
    )

    alpha_values = set(_members(ag, plan_of["alpha"]).values())
    beta_values = set(_members(ag, plan_of["beta"]).values())
    assert {both_value, one_value} <= alpha_values, (
        f"the alpha plan holds {len(alpha_values)} key(s); both imported keys expected"
    )
    assert both_value in beta_values and one_value not in beta_values, (
        f"beta plan: two-plan key present={both_value in beta_values}, "
        f"one-plan key present={one_value in beta_values}; expected True, False"
    )

    alpha = ctx.api_url(api_id, "alpha")
    beta = ctx.api_url(api_id, "beta")
    for url in (alpha, beta):
        body = _await_status(ctx, url, both_value, 200)
        assert json.loads(body) == {"s": stamp}, f"GET {url} served {body!r}"
    _await_status(ctx, alpha, one_value, 200)
    # Both keys' bindings have now reached both stages; the one-plan key stays refused on beta.
    for read in range(6):
        if read:
            time.sleep(5)
        status, body = _call(ctx, beta, one_value)
        assert (status, json.loads(body)) == (403, {"message": "Forbidden"}), (
            f"the key outside beta's plan got {status} {body!r} on the beta stage"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
