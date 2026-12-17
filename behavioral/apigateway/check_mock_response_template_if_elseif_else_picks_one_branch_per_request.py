"""mock-response-template-if-elseif-else-picks-one-branch-per-request."""
from __future__ import annotations

import json
import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-response-template-if-elseif-else-picks-one-branch-per-request"
GROUP = "mapping-template"
SERVICES = ["apigateway"]

_STATUS = '{"statusCode": 200}'
# Each request renders exactly one branch, chosen by && / || / ! over two query parameters and a
# length comparison on a third.
_RENDER = """#set($size = $input.params('size'))
#set($gift = $input.params('gift'))
#set($note = $input.params('note'))
#if($size == "L" && !($gift == "yes"))
{"box": "large"#if($note.length() > 3), "long": true#end}
#elseif($size == "L" || $gift == "yes")
{"box": "wrapped"#if($note.length() > 3), "long": true#end}
#else
{"box": "small"#if($note.length() > 3), "long": true#end}
#end"""

def _gone_ok(undo, *not_found: str):
    """A teardown step: only the resource's own not-found codes count as already gone."""

    def step() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return step


def _backoff(call, attempts: int = 8):
    """call(), retried with growing pauses only while the control plane throttles."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == attempts - 1:
                raise
            time.sleep(min(2 ** n, 30))
    raise AssertionError("unreachable")


def _signed(ctx, url: str):
    """(status, body) of a GET SigV4-signed for execute-api with the run's own credentials."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's environment carried no credentials to sign the call with"
    req = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(Credentials(key, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=20, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _until_served(ctx, url: str, budget_s: float = 90.0):
    """The first 200 from a fresh stage, else its last answer once the bound runs out."""
    deadline = time.monotonic() + min(budget_s, (ctx.time_left() or budget_s) - 30)
    while True:
        status, body = _signed(ctx, url)
        if status == 200 or time.monotonic() > deadline:
            return status, body
        time.sleep(2)



def _mock_api(ctx, apigw, request_template: str, responses, method: str = "GET",
              params=()) -> str:
    """A REST API whose /item {method} is an AWS_IAM MOCK; returns the stage base URL."""
    api_id = _backoff(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-vtl-"), description="sim2real mapping template mock",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK}))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _backoff(lambda: apigw.delete_rest_api(restApiId=api_id)),
                            "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = _backoff(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root, pathPart="item"))["id"]
    _backoff(lambda: apigw.put_method(
        restApiId=api_id, resourceId=leaf, httpMethod=method, authorizationType="AWS_IAM",
        requestParameters={f"method.request.querystring.{p}": False for p in params}))
    _backoff(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod=method, type="MOCK",
        passthroughBehavior="WHEN_NO_MATCH", requestTemplates={"application/json": request_template}))
    for code, pattern, template in responses:
        _backoff(lambda c=code: apigw.put_method_response(
            restApiId=api_id, resourceId=leaf, httpMethod=method, statusCode=c))
        extra = {"selectionPattern": pattern} if pattern else {}
        _backoff(lambda c=code, t=template, e=extra: apigw.put_integration_response(
            restApiId=api_id, resourceId=leaf, httpMethod=method, statusCode=c,
            responseTemplates={"application/json": t}, **e))
    _backoff(lambda: apigw.create_deployment(restApiId=api_id, stageName="live"))
    return f"{ctx.api_url(api_id, 'live')}/item"


def _query(base: str, **params: str) -> str:
    return f"{base}?{urllib.parse.urlencode(params, quote_via=urllib.parse.quote)}" if params else base


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An #if / #elseif / #else chain in an integration response template renders exactly the first
    branch whose condition holds for the request, with &&, || and ! evaluated over its parameters.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/models-mappings.html
    """
    apigw = ctx.client("apigateway")
    base = _mock_api(ctx, apigw, _STATUS, [("200", None, _RENDER)],
                     params=("size", "gift", "note"))

    status, body = _until_served(ctx, _query(base, size="L"))
    assert status == 200, f"the first request must be served; got {status!r} {body[:300]!r}"
    assert json.loads(body) == {"box": "large"}, (
        f"size=L without a gift must take the #if branch; got {body[:300]!r}"
    )

    cases = [
        ({"size": "L", "gift": "yes"}, {"box": "wrapped"}),
        ({"gift": "yes"}, {"box": "wrapped"}),
        ({"size": "S", "gift": "no"}, {"box": "small"}),
        ({}, {"box": "small"}),
        ({"size": "L", "note": "fragile"}, {"box": "large", "long": True}),
        ({"size": "M", "note": "ok"}, {"box": "small"}),
    ]
    seen = []
    for params, want in cases:
        status, body = _signed(ctx, _query(base, **params))
        assert status == 200, f"{params!r} must be served; got {status!r} {body[:300]!r}"
        seen.append((params, json.loads(body)))
    wrong = [(p, got) for (p, got), (_, want) in zip(seen, cases) if got != want]
    assert wrong == [], f"requests rendered the wrong branch (params, rendered): {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
