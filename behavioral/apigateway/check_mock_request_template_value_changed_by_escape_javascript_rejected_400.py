"""mock-request-template-value-changed-by-escape-javascript-rejected-400."""
from __future__ import annotations

import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-template-value-changed-by-escape-javascript-rejected-400"
GROUP = "mapping-template"
SERVICES = ["apigateway"]

# The request template accepts a name only when JavaScript escaping leaves it unchanged.
_REQUEST = """#set($name = $input.params('name'))
#if($util.escapeJavaScript($name) == $name)
{"statusCode": 200}
#else
{"statusCode": 400}
#end"""
_ACCEPTED = '{"name": "$input.params(\'name\')"}'
_REFUSED = '{"message": "name holds characters that need escaping"}'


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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A MOCK request template comparing $util.escapeJavaScript(name) with name refuses 400 a name
    holding a slash, a line break or a non-ASCII letter, and serves one escaping leaves unchanged.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    base = _mock_api(ctx, apigw, _REQUEST, [("200", None, _ACCEPTED), ("400", "400", _REFUSED)],
                     params=("name",))
    refused = (400, '{"message": "name holds characters that need escaping"}')

    status, body = _until_served(ctx, _query(base, name="north_7-x"))
    assert (status, body) == (200, '{"name": "north_7-x"}'), (
        f"a name escaping leaves unchanged must be served; got {status!r} {body[:300]!r}"
    )
    status, body = _signed(ctx, _query(base, name="two words.ok"))
    assert (status, body) == (200, '{"name": "two words.ok"}'), (
        f"a space and a dot need no escaping, so the name is served; got {status!r} {body[:300]!r}"
    )

    for name in ("a/b", "line\nbreak", "Z\u00fcrich"):
        status, body = _signed(ctx, _query(base, name=name))
        assert (status, body) == refused, (
            f"escapeJavaScript changes {name!r}, so it must be refused 400; got {status!r} "
            f"{body[:300]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
