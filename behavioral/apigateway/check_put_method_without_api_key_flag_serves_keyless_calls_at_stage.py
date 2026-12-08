"""put-method-without-api-key-flag-serves-keyless-calls-at-stage."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-method-without-api-key-flag-serves-keyless-calls-at-stage"
GROUP = "methods"
SERVICES = ["apigateway"]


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


def _call(ctx, url):
    """A keyless GET; ``(status, parsed JSON body)``."""
    resp = requests.get(url, headers={"Accept": "application/json"}, timeout=30,
                        verify=ctx.http_verify)
    return resp.status_code, json.loads(resp.text)


def _wait_for(ctx, url, want_status, budget_s=240.0):
    """Repeat the keyless GET until it answers ``want_status``: the stage goes live lazily."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 60, 30))
    pause = 1.0
    while True:
        status, body = _call(ctx, url)
        if status == want_status:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} never answered {want_status}; last {status} {body!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data", "plane:control")
def run(ctx) -> None:
    """A method put without apiKeyRequired reads back as false and serves a keyless caller at the
    stage, while its twin put with apiKeyRequired true refuses that same caller with 403.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-setup-api-keys.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-keyflag-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    flags = {}
    for part, extra in (("plain", {}), ("guarded", {"apiKeyRequired": True})):
        rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        ctx.on_cleanup(_teardown(
            lambda r=rid: ag.delete_resource(restApiId=api_id, resourceId=r), "NotFoundException"))
        put = ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET",
                            authorizationType="NONE", **extra)
        ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                           requestTemplates={"application/json": '{"statusCode": 200}'})
        ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                               statusCode="200")
        ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                    statusCode="200",
                                    responseTemplates={"application/json": json.dumps({"at": part})})
        read = ag.get_method(restApiId=api_id, resourceId=rid, httpMethod="GET")
        flags[part] = (put.get("apiKeyRequired"), read.get("apiKeyRequired"))

    assert flags == {"plain": (False, False), "guarded": (True, True)}, (
        f"apiKeyRequired as (PutMethod, GetMethod) per method was {flags!r}"
    )

    deployment = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="main", deploymentId=deployment,
                    tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="main"),
                             "NotFoundException"))
    base = ctx.rest_api_url(api_id, "main")

    plain = _wait_for(ctx, f"{base}/plain", 200)
    assert plain == {"at": "plain"}, f"the keyless call to /plain returned {plain!r}"

    guarded = _call(ctx, f"{base}/guarded")
    assert guarded == (403, {"message": "Forbidden"}), (
        f"a keyless call to the key-required twin answered {guarded!r}, expected 403 Forbidden"
    )
    again = _call(ctx, f"{base}/plain")
    assert again == (200, {"at": "plain"}), f"/plain stopped serving keyless calls: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
