"""api-key-source-authorizer-without-authorizer-rejects-header-key."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-source-authorizer-without-authorizer-rejects-header-key"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_FORBIDDEN = "Forbidden"


def _gone_ok(undo):
    """A teardown that treats NotFoundException as already deleted and backs off on throttling."""

    def run_undo() -> None:
        pause = 2.0
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return run_undo


def _tls(verify):
    """An SSL context for ``ctx.http_verify`` (True, False or a CA bundle path)."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(url, verify, headers=None):
    """GET ``url``; returns (status, body text). A connection failure raises AssertionError."""
    req = urllib.request.Request(url, method="GET", headers=headers or {})
    try:
        with urllib.request.urlopen(req, context=_tls(verify), timeout=30) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (urllib.error.URLError, OSError) as exc:
        raise AssertionError(f"stage URL {url} did not answer: {exc!r}") from exc


def _await(url, verify, want, *, headers=None, budget_s=180.0):
    """Poll ``url`` until its status is ``want``: deployments and plan keys reach the stage late."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status, body = _get(url, verify, headers)
        except AssertionError:
            if time.monotonic() > deadline:
                raise
            status, body = None, ""
        if status == want:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never answered {want} in {budget_s}s; last {status!r} {body!r}")
        time.sleep(2)


def _message(body):
    """The ``message`` member of an execute-api JSON error body, or the raw text."""
    try:
        return json.loads(body).get("message")
    except ValueError:
        return body


def _set_source(ag, api_id, source):
    """Patch the API's apiKeySource and return the value the update answered."""
    return ag.update_rest_api(
        restApiId=api_id,
        patchOperations=[{"op": "replace", "path": "/apiKeySource", "value": source}],
    ).get("apiKeySource")


def _drop_plan(ag, plan_id, api_id, stage):
    """Detach the plan from the stage, then delete the plan."""
    ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
        {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{stage}"}])
    ag.delete_usage_plan(usagePlanId=plan_id)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With apiKeySource AUTHORIZER and no authorizer, a valid planned key in X-API-Key is refused 403;
    the same key and request are served under HEADER, before the switch and after switching back.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-key-source.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-keysource-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_rest_api(restApiId=api_id)))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                  authorizationType="NONE", apiKeyRequired=True)
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": '{"served": true}'})

    stage = "metered"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_stage(restApiId=api_id, stageName=stage)))

    key = ag.create_api_key(name=ctx.unique_name("sim2real-keysource-key-"), enabled=True,
                            tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda kid=key["id"]: ag.delete_api_key(apiKey=kid)))
    plan_id = ag.create_usage_plan(name=ctx.unique_name("sim2real-keysource-plan-"),
                                   apiStages=[{"apiId": api_id, "stage": stage}],
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_plan(ag, plan_id, api_id, stage)))
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key["id"], keyType="API_KEY")

    url = ctx.api_url(api_id, stage).rstrip("/") + "/"
    with_key = {"x-api-key": key["value"]}

    assert ag.get_rest_api(restApiId=api_id).get("apiKeySource") == "HEADER", (
        "a new REST API did not read back apiKeySource HEADER"
    )
    served = _await(url, ctx.http_verify, 200, headers=with_key)
    assert json.loads(served) == {"served": True}, f"HEADER-sourced key call returned {served!r}"

    answered = _set_source(ag, api_id, "AUTHORIZER")
    assert answered == "AUTHORIZER", f"UpdateRestApi answered apiKeySource={answered!r}"
    stored = ag.get_rest_api(restApiId=api_id).get("apiKeySource")
    assert stored == "AUTHORIZER", f"GetRestApi read apiKeySource={stored!r} after the update"
    ag.create_deployment(restApiId=api_id, stageName=stage)

    refused = _await(url, ctx.http_verify, 403, headers=with_key)
    assert _message(refused) == _FORBIDDEN, (
        f"a header key under apiKeySource AUTHORIZER was refused with body {refused!r}"
    )

    answered = _set_source(ag, api_id, "HEADER")
    assert answered == "HEADER", f"UpdateRestApi answered apiKeySource={answered!r} on restore"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    again = _await(url, ctx.http_verify, 200, headers=with_key)
    assert json.loads(again) == {"served": True}, f"restored HEADER key call returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
