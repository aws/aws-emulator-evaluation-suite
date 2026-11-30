"""explicit-verb-method-takes-precedence-over-any-and-get-method-post-stays-not-found."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explicit-verb-method-takes-precedence-over-any-and-get-method-post-stays-not-found"
GROUP = "resource-model"
SERVICES = ["apigateway"]

_STAGE = "beta"
_AGREEMENT = "dua-1"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """On a resource with GET and ANY, the stage serves GET from the GET method and POST from ANY,
    yet GetMethod for POST is NotFoundException; once GET is deleted and redeployed, ANY serves GET.
    A grant or lookup that names a verb must match how the gateway actually routes that verb.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-agr-any-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(ag, api_id))
    root_id = next(r["id"] for r in _resources(ag, api_id) if r["path"] == "/")
    parent_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="data-agreements")["id"]
    child_id = ag.create_resource(restApiId=api_id, parentId=parent_id, pathPart="{agreementId}")["id"]
    _mock_method(ag, api_id, child_id, "GET", "explicit")
    _mock_method(ag, api_id, child_id, "ANY", "any")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    child = next(r for r in _resources(ag, api_id) if r["id"] == child_id)
    assert sorted(child.get("resourceMethods") or {}) == ["ANY", "GET"], (
        f"the resource lists methods {sorted(child.get('resourceMethods') or {})!r}"
    )
    want = ("NotFoundException", "Invalid Method identifier specified")
    got = _error(lambda: ag.get_method(restApiId=api_id, resourceId=child_id, httpMethod="POST"))
    assert got == want, f"GetMethod POST beside ANY returned {got!r}, expected {want!r}"

    url = f"{ctx.rest_api_url(api_id, _STAGE).rstrip('/')}/data-agreements/{_AGREEMENT}"
    creds = _caller_credentials(ctx)
    served = _served(ctx, url, creds, "GET", {"route": "explicit", "verb": "GET"})
    assert served == {"route": "explicit", "verb": "GET"}, f"GET was served {served!r}"
    served = _served(ctx, url, creds, "POST", {"route": "any", "verb": "POST"})
    assert served == {"route": "any", "verb": "POST"}, f"POST was served {served!r}"

    ag.delete_method(restApiId=api_id, resourceId=child_id, httpMethod="GET")
    got = _error(lambda: ag.get_method(restApiId=api_id, resourceId=child_id, httpMethod="GET"))
    assert got == want, f"GetMethod GET after DeleteMethod returned {got!r}, expected {want!r}"
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    served = _served(ctx, url, creds, "GET", {"route": "any", "verb": "GET"})
    assert served == {"route": "any", "verb": "GET"}, f"after the redeploy GET was served {served!r}"


#: A new deployment becomes servable at the stage asynchronously; this bounds the wait.
_SERVE_DEADLINE_S = 180.0


def _mock_method(ag, api_id: str, resource_id: str, verb: str, route: str) -> None:
    """An AWS_IAM method with a MOCK integration answering which method served the request."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                  authorizationType="AWS_IAM")
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod=verb, type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                           statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, statusCode="200",
        selectionPattern="",
        responseTemplates={"application/json":
                           '{"route": "' + route + '", "verb": "$context.httpMethod"}'})


def _resources(ag, api_id: str) -> list:
    return [r for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
            for r in page["items"]]


def _delete_rest_api(ag, api_id: str, budget_s: float = 150.0) -> None:
    """DeleteRestApi is rate-limited per account: retry that refusal only; any other failure raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or time.monotonic() > deadline:
                raise
        time.sleep(10)


def _error(fn) -> tuple:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError("the call succeeded where AWS refuses it")


def _caller_credentials(ctx):
    """The run's credentials, through the one sanctioned seam."""
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() carried no credentials to sign with"
    return Credentials(akid, secret, env.get("AWS_SESSION_TOKEN"))


def _invoke(ctx, url: str, creds, method: str):
    """(status, body) of one request SigV4-signed for execute-api."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    data = b"{}" if method == "POST" else None
    req = AWSRequest(method=method, url=url, data=data,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    request = urllib.request.Request(url, data=data, method=method, headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(request, timeout=15) as resp:  # noqa: S310 - https stage URL
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _served(ctx, url: str, creds, method: str, want: dict) -> dict:
    """Re-issue the request until the stage answers 200 with `want` (a deployment lands
    asynchronously); return the last parsed body, which the caller asserts on."""
    deadline = time.monotonic() + _SERVE_DEADLINE_S
    while True:
        status, body = _invoke(ctx, url, creds, method)
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if (status == 200 and parsed == want) or time.monotonic() >= deadline:
            return {"status": status, "body": body[:300]} if status != 200 else parsed
        time.sleep(3)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
