"""default-api-key-source-reads-header-and-refuses-query-string-key."""
from __future__ import annotations

import json
import re
import time
import urllib.parse

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-api-key-source-reads-header-and-refuses-query-string-key"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_MARKER = "metered-call-served"
_TEN = re.compile(r"[a-z0-9]{10}")
_SIX = re.compile(r"[a-z0-9]{6}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_api(ag, api_id):
    """DeleteRestApi is rate limited per account, so a throttled delete backs off and retries."""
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


def _drop_plan(ag, plan_id, api_id, stage):
    """Detach the plan from its stage, then delete it."""
    try:
        ag.update_usage_plan(
            usagePlanId=plan_id,
            patchOperations=[{"op": "remove", "path": "/apiStages", "value": f"{api_id}:{stage}"}],
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    ag.delete_usage_plan(usagePlanId=plan_id)


def _keys(ctx):
    """The run's signing keys, as handed to the check's own tools."""
    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"), (
        "the run supplied no signing keys"
    )
    return Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )


def _get(ctx, creds, url, headers=None):
    """A signed execute-api GET: (status, body text), status None while the host is unreachable."""
    req = AWSRequest(method="GET", url=url, headers=dict(headers or {}))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    try:
        resp = requests.get(url, headers=dict(req.headers.items()), timeout=20,
                            verify=ctx.http_verify)
    except requests.ConnectionError as exc:
        # A new API's host can take a moment to resolve; the status None says so.
        return None, f"unreachable: {type(exc).__name__}"
    return resp.status_code, resp.text


def _await(probe, accept, what, ctx, budget_s=240.0):
    """Repeat ``probe()`` with backoff until ``accept`` holds for its result; raise at the bound."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    pause = 1.0
    while True:
        result = probe()
        if accept(result):
            return result
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never held; last answer {result!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _message(text):
    try:
        return json.loads(text).get("message")
    except (ValueError, AttributeError):
        return None


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A REST API created without apiKeySource reads it as HEADER: the stage meters a key sent in
    X-API-Key, and refuses the same key passed as an x-api-key query parameter with 403 Forbidden.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-key-source.html
    """
    ag = ctx.client("apigateway")
    created = ag.create_rest_api(
        name=ctx.unique_name("sim2real-keysrc-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = created["id"]
    ctx.on_cleanup(lambda: _delete_api(ag, api_id))
    assert _TEN.fullmatch(api_id), f"CreateRestApi minted an id of length {len(api_id)}"
    assert created.get("apiKeySource") == "HEADER", (
        f"CreateRestApi without apiKeySource answered {created.get('apiKeySource')!r}, not 'HEADER'"
    )
    stored = ag.get_rest_api(restApiId=api_id).get("apiKeySource")
    assert stored == "HEADER", f"GetRestApi reports apiKeySource {stored!r}, not 'HEADER'"

    root = created["rootResourceId"]
    res = ag.create_resource(restApiId=api_id, parentId=root, pathPart="metered")["id"]
    ag.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                  authorizationType="AWS_IAM", apiKeyRequired=True)
    ag.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps({"result": _MARKER})},
    )
    stage = "keysrc"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName=stage),
                             "NotFoundException"))

    plan_id = ag.create_usage_plan(
        name=ctx.unique_name("sim2real-keysrc-plan-"),
        apiStages=[{"apiId": api_id, "stage": stage}],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: _drop_plan(ag, plan_id, api_id, stage), "NotFoundException"))
    assert _SIX.fullmatch(plan_id), f"CreateUsagePlan minted an id of length {len(plan_id)}"
    key = ag.create_api_key(name=ctx.unique_name("sim2real-keysrc-key-"), enabled=True,
                            tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda kid=key["id"]: ag.delete_api_key(apiKey=kid),
                             "NotFoundException"))
    assert _TEN.fullmatch(key["id"]), f"CreateApiKey minted an id of length {len(key['id'])}"
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key["id"], keyType="API_KEY")

    creds = _keys(ctx)
    url = f"{ctx.api_url(api_id, stage)}/metered"
    in_header = {"x-api-key": key["value"]}
    # fixed-wait: a new API's execute-api host is published with no signal to poll, and a lookup
    # made before it exists is cached as a miss, so the first dial waits for publication.
    time.sleep(20)
    status, text = _await(
        lambda: _get(ctx, creds, url, in_header),
        lambda r: r[0] == 200 and _MARKER in r[1],
        "a signed GET carrying the plan's key in X-API-Key to be served", ctx,
    )
    assert json.loads(text) == {"result": _MARKER}, f"the served body was {text!r}"

    query_url = f"{url}?{urllib.parse.urlencode({'x-api-key': key['value']})}"
    status, text = _get(ctx, creds, query_url)
    assert (status, _message(text)) == (403, "Forbidden"), (
        f"the key sent as a query parameter to a HEADER-sourced API answered {status}: {text!r}, "
        f"expected 403 Forbidden"
    )
    assert _MARKER not in text, f"the query-string request reached the integration: {text!r}"

    status, text = _get(ctx, creds, url)
    assert (status, _message(text)) == (403, "Forbidden"), (
        f"a signed GET without any key answered {status}: {text!r}, expected 403 Forbidden"
    )

    # Edge nodes pick up a key association independently, so the control is polled again.
    status, text = _await(
        lambda: _get(ctx, creds, url, in_header),
        lambda r: r[0] == 200 and _MARKER in r[1],
        "the header-borne key to be served again after the refusals", ctx,
    )
    assert json.loads(text) == {"result": _MARKER}, f"the served body was {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
