"""integration-header-mapping-renames-the-method-header-for-the-backend."""
from __future__ import annotations

import json
import secrets
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integration-header-mapping-renames-the-method-header-for-the-backend"
GROUP = "parameter-mapping"
SERVICES = ["apigateway"]

# The backend reports both header names it may receive.
_ECHO = ('{"DogsAge0": "$util.escapeJavaScript($input.params(\'DogsAge0\'))", '
         '"puppies": "$util.escapeJavaScript($input.params(\'puppies\'))"}')


def _paced(call, attempts: int = 8):
    """Run ``call``, backing off only while the control plane answers TooManyRequestsException."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(20.0, 1.5 * 2**attempt))
    raise AssertionError("no attempt was made")


def _on_missing_ok(undo, *missing: str):
    """A cleanup that accepts only the resource's own not-found codes as already deleted."""

    def cleanup() -> None:
        try:
            _paced(undo, attempts=9)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return cleanup


def _get(ctx, url: str, headers: dict, *, sign: bool) -> tuple[int | None, object]:
    """(status, parsed body) of one GET, SigV4-signed when ``sign``; a transport failure gives None."""
    headers = {"Accept": "application/json", **headers}
    if sign:
        env = ctx.subprocess_env()
        creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                            env.get("AWS_SESSION_TOKEN"))
        req = AWSRequest(method="GET", url=url, headers=headers)
        SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
        headers = dict(req.headers)
    try:
        resp = requests.get(url, headers=headers, timeout=20, verify=ctx.http_verify)
    except requests.RequestException as exc:
        return None, repr(exc)
    try:
        return resp.status_code, json.loads(resp.text)
    except ValueError:
        return resp.status_code, resp.text


def _until(ctx, probe, wanted, what: str):
    """Repeat ``probe()`` until it returns ``wanted``; raises at the deadline with the last answer."""
    left = ctx.time_left()
    budget_s = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got == wanted:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {wanted!r} within {budget_s}s, last {got!r}")
        time.sleep(2.0)


def _drop_plan(ag, plan_id: str, api_stage: str) -> None:
    """Detach the plan's one API stage, which DeleteUsagePlan requires, then delete the plan."""
    plan = ag.get_usage_plan(usagePlanId=plan_id)
    if plan.get("apiStages"):
        ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": api_stage}])
    ag.delete_usage_plan(usagePlanId=plan_id)


def _route(ag, api_id: str, root: str, part: str, method: dict, integration: dict,
           template: str | None) -> None:
    """GET /part with the given method settings and integration, every status answered as 200."""
    res = _paced(lambda: ag.create_resource(restApiId=api_id, parentId=root, pathPart=part))["id"]
    where = {"restApiId": api_id, "resourceId": res, "httpMethod": "GET"}
    _paced(lambda: ag.put_method(**method, **where))
    _paced(lambda: ag.put_integration(**integration, **where))
    _paced(lambda: ag.put_method_response(statusCode="200", **where))
    extra = {"responseTemplates": {"application/json": template}} if template else {}
    _paced(lambda: ag.put_integration_response(statusCode="200", selectionPattern="", **extra,
                                               **where))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A requestParameters entry mapping method.request.header.puppies to integration.request.header.
    DogsAge0 delivers the client's value to the backend under DogsAge0 and not under puppies.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/request-response-data-mappings.html
    """
    ag = ctx.client("apigateway")
    api_id = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-hdrmap-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))["id"]
    ctx.on_cleanup(_on_missing_ok(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in _paced(lambda: ag.get_resources(restApiId=api_id))["items"]
                if r["path"] == "/")
    stage = "s" + secrets.token_hex(4)
    base = ctx.rest_api_url(api_id, stage)
    key_value = secrets.token_hex(20)

    _route(ag, api_id, root, "echo", {"authorizationType": "NONE", "apiKeyRequired": True},
           {"type": "MOCK", "requestTemplates": {"application/json": '{"statusCode": 200}'}}, _ECHO)
    _route(ag, api_id, root, "front",
           {"authorizationType": "AWS_IAM",
            "requestParameters": {"method.request.header.puppies": False}},
           {"type": "HTTP", "integrationHttpMethod": "GET", "uri": f"{base}/echo",
            "requestParameters": {"integration.request.header.DogsAge0": "method.request.header.puppies",
                                  "integration.request.header.x-api-key": f"'{key_value}'"}},
           None)

    _paced(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))
    ctx.on_cleanup(_on_missing_ok(lambda: ag.delete_stage(restApiId=api_id, stageName=stage),
                                  "NotFoundException"))
    key_id = _paced(lambda: ag.create_api_key(
        name=ctx.unique_name("sim2real-hdrmap-key-"), value=key_value, enabled=True,
        tags={"sim2real": CHECK}))["id"]
    ctx.on_cleanup(_on_missing_ok(lambda: ag.delete_api_key(apiKey=key_id), "NotFoundException"))
    plan_id = _paced(lambda: ag.create_usage_plan(
        name=ctx.unique_name("sim2real-hdrmap-plan-"), apiStages=[{"apiId": api_id, "stage": stage}],
        tags={"sim2real": CHECK}))["id"]
    ctx.on_cleanup(_on_missing_ok(lambda: _drop_plan(ag, plan_id, f"{api_id}:{stage}"),
                                  "NotFoundException"))
    _paced(lambda: ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY"))

    # Control: called directly with its key, the backend reports each header under its own name.
    _until(ctx, lambda: _get(ctx, f"{base}/echo", {"x-api-key": key_value, "puppies": "4"},
                             sign=False),
           (200, {"DogsAge0": "", "puppies": "4"}), "the backend echoing a header it was sent")
    refused = _get(ctx, f"{base}/echo", {"puppies": "4"}, sign=False)
    assert refused == (403, {"message": "Forbidden"}), (
        f"the backend must refuse a request without its API key; got {refused!r}")

    got = _until(ctx, lambda: _get(ctx, f"{base}/front", {"puppies": "7"}, sign=True),
                 (200, {"DogsAge0": "7", "puppies": ""}),
                 "the front's mapped header reaching the backend renamed")
    assert got == (200, {"DogsAge0": "7", "puppies": ""}), f"the front answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
