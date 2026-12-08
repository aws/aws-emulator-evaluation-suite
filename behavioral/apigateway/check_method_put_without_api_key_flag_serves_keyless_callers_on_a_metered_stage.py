"""method-put-without-api-key-flag-serves-keyless-callers-on-a-metered-stage."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "method-put-without-api-key-flag-serves-keyless-callers-on-a-metered-stage"
GROUP = "api-keys"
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


def _mock_get(ag, api_id: str, resource_id: str, label: str, **method_args) -> None:
    """A GET on ``resource_id`` answered by a MOCK integration with body {"route": label}."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                  authorizationType="NONE", **method_args)
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": f'{{"route": "{label}"}}'})


def _detach_plan(ag, plan_id: str, api_id: str, stage: str) -> None:
    """Remove the plan's stage binding, then the plan; AWS refuses to delete a bound plan."""
    ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
        {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{stage}"}])
    ag.delete_usage_plan(usagePlanId=plan_id)


def _get_until(url: str, headers: dict, verify, want: int, *, budget_s: float = 150.0):
    """GET ``url`` until it answers ``want``; key and deployment changes reach a stage late."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = requests.get(url, headers=headers, timeout=15, verify=verify)
        if resp.status_code == want:
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url} never answered {want} in {budget_s}s; last {resp.status_code} {resp.text!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A method put without apiKeyRequired reads back false and is served to a caller with no key,
    on the same metered stage where its twin put with apiKeyRequired=true refuses that caller.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-lambda-proxy-integration-using-cli.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-keydefault-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    open_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="open")["id"]
    keyed_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="keyed")["id"]
    _mock_get(ag, api_id, open_id, "open")
    _mock_get(ag, api_id, keyed_id, "keyed", apiKeyRequired=True)

    open_flag = ag.get_method(restApiId=api_id, resourceId=open_id, httpMethod="GET")["apiKeyRequired"]
    keyed_flag = ag.get_method(restApiId=api_id, resourceId=keyed_id, httpMethod="GET")["apiKeyRequired"]
    assert open_flag is False, f"a method put without apiKeyRequired read back {open_flag!r}, not False"
    assert keyed_flag is True, f"a method put with apiKeyRequired=true read back {keyed_flag!r}"

    stage = "live"
    ag.create_deployment(restApiId=api_id, stageName=stage)

    plan_id = ag.create_usage_plan(name=ctx.unique_name("sim2real-keydefault-plan-"),
                                   apiStages=[{"apiId": api_id, "stage": stage}],
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: _detach_plan(ag, plan_id, api_id, stage), "NotFoundException"))
    key = ag.create_api_key(name=ctx.unique_name("sim2real-keydefault-key-"), enabled=True,
                            tags={"sim2real": CHECK})
    key_id, key_value = key["id"], key["value"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_api_key(apiKey=key_id), "NotFoundException"))
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    ctx.on_cleanup(_teardown(lambda: ag.delete_usage_plan_key(usagePlanId=plan_id, keyId=key_id),
                             "NotFoundException"))

    base = ctx.api_url(api_id, stage)
    verify = ctx.http_verify

    # The keyed twin is served with the plan's key once the key reaches the stage.
    keyed_ok = _get_until(f"{base}/keyed", {"x-api-key": key_value}, verify, 200)
    assert keyed_ok.json() == {"route": "keyed"}, f"keyed route with its key served {keyed_ok.text!r}"

    keyed_bare = requests.get(f"{base}/keyed", timeout=15, verify=verify)
    assert keyed_bare.status_code == 403, (
        f"the apiKeyRequired=true twin served a keyless caller: {keyed_bare.status_code} {keyed_bare.text!r}"
    )
    assert keyed_bare.json() == {"message": "Forbidden"}, f"keyless refusal body was {keyed_bare.text!r}"

    open_bare = requests.get(f"{base}/open", timeout=15, verify=verify)
    assert open_bare.status_code == 200, (
        f"the method put without apiKeyRequired refused a keyless caller: "
        f"{open_bare.status_code} {open_bare.text!r}"
    )
    assert open_bare.json() == {"route": "open"}, f"keyless call to the open route served {open_bare.text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
