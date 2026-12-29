"""import-api-keys-disabled-row-joins-the-plan-but-its-key-is-rejected."""
from __future__ import annotations

import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-api-keys-disabled-row-joins-the-plan-but-its-key-is-rejected"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_FORBIDDEN = '{"message":"Forbidden"}'


def _guarded(undo, *missing: str):
    """A cleanup that runs ``undo()`` and re-raises any error except the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _discard_api(ag, api_id: str) -> None:
    """DeleteRestApi, backing off within a fixed number of tries while deletes are rate limited."""
    nap = 2.0
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 30.0)


def _retire_plan(ag, plan_id: str, api_id: str, stage: str) -> None:
    """Detach the plan's API stage, which DeleteUsagePlan requires, then delete the plan."""
    ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
        {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{stage}"}])
    ag.delete_usage_plan(usagePlanId=plan_id)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _call(url: str, verify, key: str | None) -> tuple[int | None, str]:
    """(status, body) of a GET carrying ``key`` as x-api-key; no response gives (None, repr)."""
    headers = {"x-api-key": key} if key else {}
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, repr(exc)


def _admitted(ctx, url: str, key: str) -> tuple[int | None, str]:
    """GET with ``key`` until the stage admits it (a key or plan change reaching the stage)."""
    left = ctx.time_left()
    cap = 150.0 if left is None else max(5.0, min(150.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        got = _call(url, ctx.http_verify, key)
        if got[0] == 200:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never admitted the key; last answer {got!r}")
        time.sleep(2.0)


def _plan_keys(ctx, ag, plan_id: str, want: set) -> set:
    """The plan's key ids, read until they hold ``want`` or the deadline passes (an import landing)."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        ids = {k["id"] for page in ag.get_paginator("get_usage_plan_keys").paginate(
            usagePlanId=plan_id) for k in page["items"]}
        if want <= ids or time.monotonic() > deadline:
            return ids
        time.sleep(2.0)


def _key_value(ctx, label: str) -> str:
    """A unique key value of letters and digits, inside the 20 to 128 character bound."""
    raw = re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name(f"sim2real{label}"))
    return (raw + "0" * 20)[:max(20, min(len(raw), 64))]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An imported CSV row with Enabled false still joins the key to its UsagePlanIds plan, yet the
    stage answers that key 403 while an enabled row's key is served, until the key is enabled.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-key-file-format.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-keyflag-"),
        description="sim2real imported key enabled flag",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "import-key-flag"},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _discard_api(ag, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi id has {len(api_id)} chars"

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                  authorizationType="NONE", apiKeyRequired=True)
    ag.put_integration(restApiId=api_id, resourceId=root_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                                statusCode="200", selectionPattern="",
                                responseTemplates={"application/json": "key-accepted"})
    stage = "metered"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_guarded(lambda a=api_id: ag.delete_stage(restApiId=a, stageName=stage),
                            "NotFoundException"))

    plan_id = ag.create_usage_plan(name=ctx.unique_name("sim2real-keyflag-plan-"),
                                   apiStages=[{"apiId": api_id, "stage": stage}],
                                   tags={"sim2real": "import-key-flag"})["id"]
    ctx.on_cleanup(_guarded(lambda p=plan_id: _retire_plan(ag, p, api_id, stage),
                            "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{6}", plan_id), f"CreateUsagePlan id has {len(plan_id)} chars"

    on_name, off_name = ctx.unique_name("sim2real-on-"), ctx.unique_name("sim2real-off-")
    on_value, off_value = _key_value(ctx, "on"), _key_value(ctx, "off")
    csv = (f"Name,Key,Enabled,UsagePlanIds\n"
           f"{on_name},{on_value},true,{plan_id}\n"
           f"{off_name},{off_value},false,{plan_id}\n")
    imported = ag.import_api_keys(body=csv.encode(), format="csv", failOnWarnings=True)
    for key_id in imported.get("ids", []):
        ctx.on_cleanup(_guarded(lambda k=key_id: ag.delete_api_key(apiKey=k),
                                "NotFoundException"))
    assert len(imported.get("ids", [])) == 2 and not imported.get("warnings"), (
        f"ImportApiKeys returned {len(imported.get('ids', []))} id(s), "
        f"warnings {imported.get('warnings')!r}")
    assert all(re.fullmatch(r"[a-z0-9]{10}", k) for k in imported["ids"]), (
        f"ImportApiKeys id lengths {[len(k) for k in imported['ids']]!r}")
    assert len(set(imported["ids"])) == 2, "ImportApiKeys returned the same id for both rows"

    by_value = {}
    for key_id in imported["ids"]:
        key = ag.get_api_key(apiKey=key_id, includeValue=True)
        by_value[key["value"]] = (key["id"], key["name"], key["enabled"])
    assert set(by_value) == {on_value, off_value}, "the imported keys hold other values"
    on_id, off_id = by_value[on_value][0], by_value[off_value][0]
    assert (by_value[on_value][1:], by_value[off_value][1:]) == (
        (on_name, True), (off_name, False)), (
        f"name and enabled read {by_value[on_value][1:]!r} and {by_value[off_value][1:]!r}")

    joined = _plan_keys(ctx, ag, plan_id, {on_id, off_id})
    assert joined == {on_id, off_id}, (
        f"the plan holds {len(joined)} key(s); on joined={on_id in joined}, "
        f"off joined={off_id in joined}")

    url = ctx.rest_api_url(api_id, stage)
    served = _admitted(ctx, url, on_value)
    assert served == (200, "key-accepted"), f"the enabled imported key got {served!r}"
    refused = _call(url, ctx.http_verify, off_value)
    assert refused == (403, _FORBIDDEN), f"the disabled imported key got {refused!r}"
    keyless = _call(url, ctx.http_verify, None)
    assert keyless == (403, _FORBIDDEN), f"a request with no key got {keyless!r}"

    ag.update_api_key(apiKey=off_id,
                      patchOperations=[{"op": "replace", "path": "/enabled", "value": "true"}])
    assert ag.get_api_key(apiKey=off_id)["enabled"] is True, "the key did not read enabled"
    now_served = _admitted(ctx, url, off_value)
    assert now_served == (200, "key-accepted"), f"the key once enabled got {now_served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
