"""usage-plan-key-association-admits-the-key-and-removal-withdraws-it."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "usage-plan-key-association-admits-the-key-and-removal-withdraws-it"
GROUP = "usage-plans"
SERVICES = ["apigateway"]

_BODY = {"metered": True}
_API_OR_KEY_ID = re.compile(r"[a-z0-9]{10}")
_PLAN_ID = re.compile(r"[a-z0-9]{6}")


def _guarded(undo, *gone_codes):
    """A cleanup running ``undo()``; only ``gone_codes`` mean the resource was already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _remove_api(ag, api_id):
    """Delete the REST API, backing off while the per-account DeleteRestApi rate throttles it."""
    pause = 2.0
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
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _remove_plan(ag, plan_id, stage_ref):
    """A plan still bound to a stage is unbound first, then deleted."""
    try:
        ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": stage_ref}])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    ag.delete_usage_plan(usagePlanId=plan_id)


def _credentials(ctx):
    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"), (
        "the run supplied no signing keys"
    )
    return Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )


def _invoke(ctx, creds, url, api_key):
    """A signed GET carrying ``api_key`` in X-API-Key: (status, text), None if unreachable."""
    req = AWSRequest(method="GET", url=url, headers={"x-api-key": api_key})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    try:
        resp = requests.get(url, headers=dict(req.headers.items()), timeout=20,
                            verify=ctx.http_verify)
    except requests.ConnectionError as exc:
        return None, f"unreachable: {type(exc).__name__}"
    return resp.status_code, resp.text


def _converge(ctx, probe, want, what, budget_s=300.0):
    """Poll ``probe()`` with backoff until its status is ``want``; the guide allows minutes."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 40) if left else budget_s)
    pause = 1.0
    while True:
        status, text = probe()
        if status == want:
            return status, text
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: still {status!r} {text[:200]!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _refusal(text):
    try:
        return json.loads(text)
    except ValueError:
        return text


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An enabled API key outside the usage plan is refused 403 Forbidden by an apiKeyRequired
    method; CreateUsagePlanKey makes the stage serve it, and DeleteUsagePlanKey refuses it again.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html
    """
    ag = ctx.client("apigateway")
    api = ag.create_rest_api(name=ctx.unique_name("sim2real-upkey-"),
                             endpointConfiguration={"types": ["REGIONAL"]},
                             tags={"sim2real": CHECK})
    api_id = api["id"]
    ctx.on_cleanup(lambda: _remove_api(ag, api_id))
    assert _API_OR_KEY_ID.fullmatch(api_id), f"CreateRestApi minted an id of length {len(api_id)}"
    leaf = ag.create_resource(restApiId=api_id, parentId=api["rootResourceId"],
                              pathPart="quota")["id"]
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                  authorizationType="AWS_IAM", apiKeyRequired=True)
    ag.put_integration(restApiId=api_id, resourceId=leaf, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": json.dumps(_BODY)})
    stage = "metering"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_guarded(lambda: ag.delete_stage(restApiId=api_id, stageName=stage),
                            "NotFoundException"))

    plan_id = ag.create_usage_plan(name=ctx.unique_name("sim2real-upkey-plan-"),
                                   apiStages=[{"apiId": api_id, "stage": stage}],
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_guarded(lambda: _remove_plan(ag, plan_id, f"{api_id}:{stage}"),
                            "NotFoundException"))
    assert _PLAN_ID.fullmatch(plan_id), f"CreateUsagePlan minted an id of length {len(plan_id)}"
    member = ag.create_api_key(name=ctx.unique_name("sim2real-upkey-member-"), enabled=True,
                               tags={"sim2real": CHECK})
    ctx.on_cleanup(_guarded(lambda kid=member["id"]: ag.delete_api_key(apiKey=kid),
                            "NotFoundException"))
    joiner = ag.create_api_key(name=ctx.unique_name("sim2real-upkey-joiner-"), enabled=True,
                               tags={"sim2real": CHECK})
    ctx.on_cleanup(_guarded(lambda kid=joiner["id"]: ag.delete_api_key(apiKey=kid),
                            "NotFoundException"))
    for minted in (member["id"], joiner["id"]):
        assert _API_OR_KEY_ID.fullmatch(minted), (
            f"CreateApiKey minted an id of length {len(minted)}"
        )
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=member["id"], keyType="API_KEY")

    creds = _credentials(ctx)
    url = f"{ctx.api_url(api_id, stage)}/quota"
    # fixed-wait: a new API's execute-api host is published with no signal to poll, and a lookup
    # made before it exists is cached as a miss, so the first dial waits for publication.
    time.sleep(20)
    status, text = _converge(ctx, lambda: _invoke(ctx, creds, url, member["value"]), 200,
                             "the key already in the plan was never served")
    assert json.loads(text) == _BODY, f"the plan member was served {text!r}"

    status, text = _invoke(ctx, creds, url, joiner["value"])
    assert (status, _refusal(text)) == (403, {"message": "Forbidden"}), (
        f"an enabled key outside the plan answered {status} {text!r}, expected 403 Forbidden"
    )

    added = ag.create_usage_plan_key(usagePlanId=plan_id, keyId=joiner["id"], keyType="API_KEY")
    assert (added["id"], added["type"]) == (joiner["id"], "API_KEY"), (
        f"CreateUsagePlanKey answered id-match={added['id'] == joiner['id']} type={added['type']!r}"
    )
    listed = {k["id"] for k in ag.get_usage_plan_keys(usagePlanId=plan_id)["items"]}
    assert listed == {member["id"], joiner["id"]}, (
        f"GetUsagePlanKeys lists {len(listed)} key(s), expected exactly the two associated keys"
    )
    status, text = _converge(ctx, lambda: _invoke(ctx, creds, url, joiner["value"]), 200,
                             "the newly associated key was never served")
    assert json.loads(text) == _BODY, f"the newly associated key was served {text!r}"

    ag.delete_usage_plan_key(usagePlanId=plan_id, keyId=joiner["id"])
    remaining = {k["id"] for k in ag.get_usage_plan_keys(usagePlanId=plan_id)["items"]}
    assert remaining == {member["id"]}, (
        f"after DeleteUsagePlanKey GetUsagePlanKeys lists {len(remaining)} key(s); member listed="
        f"{member['id'] in remaining}, removed key listed={joiner['id'] in remaining}"
    )
    status, text = _converge(ctx, lambda: _invoke(ctx, creds, url, joiner["value"]), 403,
                             "the key removed from the plan kept being served")
    assert _refusal(text) == {"message": "Forbidden"}, (
        f"the removed key was refused with {text!r}, expected the Forbidden body"
    )
    status, text = _converge(ctx, lambda: _invoke(ctx, creds, url, member["value"]), 200,
                             "the remaining plan member stopped being served")
    assert json.loads(text) == _BODY, f"the remaining member was served {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
