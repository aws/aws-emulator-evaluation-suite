"""mock-request-override-values-read-back-in-the-same-request-template."""
from __future__ import annotations

import json
import time
import urllib.parse

import requests

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-override-values-read-back-in-the-same-request-template"
GROUP = "mapping-template"
SERVICES = ["apigateway"]

# The request template overrides a header and a query string, then routes the MOCK on what the
# overrides read back as: 200 when both hold the assigned values, 404 otherwise.
_REQUEST = (
    "#set($lvl = $input.params('lvl'))\n"
    "#set($context.requestOverride.header.xtier = \"gold-$lvl\")\n"
    "#set($context.requestOverride.querystring.zone = \"z$lvl\")\n"
    "#if($context.requestOverride.header.xtier == \"gold-$lvl\""
    " && $context.requestOverride.querystring.zone == \"z$lvl\")\n"
    "{\"statusCode\": 200}\n"
    "#else\n"
    "{\"statusCode\": 404}\n"
    "#end"
)
_RESPONSE = (
    "{\"routed\": \"$context.requestOverride.header.xtier|$context.requestOverride.querystring.zone\","
    " \"zone\": \"$input.params('zone')\", \"lvl\": \"$input.params('lvl')\"}"
)
_MISSED = "{\"routed\": \"missed\"}"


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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Values assigned to $context.requestOverride in a MOCK request template read back in that template,
    so a template can route on them, while the method's own query string keeps the client's value.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-override-request-response-parameters.html
    """
    apigw = ctx.client("apigateway")
    api = _backoff(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-reqovr-"), description="sim2real request override mock",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK}))
    api_id = api["id"]
    ctx.on_cleanup(_gone_ok(lambda: _backoff(lambda: apigw.delete_rest_api(restApiId=api_id)),
                            "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = _backoff(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root, pathPart="tier"))["id"]
    _backoff(lambda: apigw.put_method(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", authorizationType="AWS_IAM",
        requestParameters={"method.request.querystring.lvl": False,
                           "method.request.querystring.zone": False}))
    _backoff(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": _REQUEST}))
    for code, pattern, template in (("200", None, _RESPONSE), ("404", "404", _MISSED)):
        _backoff(lambda c=code: apigw.put_method_response(
            restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode=c))
        extra = {"selectionPattern": pattern} if pattern else {}
        _backoff(lambda c=code, t=template, e=extra: apigw.put_integration_response(
            restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode=c,
            responseTemplates={"application/json": t}, **e))
    _backoff(lambda: apigw.create_deployment(restApiId=api_id, stageName="live"))

    base = f"{ctx.api_url(api_id, 'live')}/tier"
    status, body = _until_served(ctx, f"{base}?{urllib.parse.urlencode({'lvl': '7', 'zone': 'north'})}")
    assert status == 200, (
        f"overrides read back in the request template must route the MOCK to 200; got {status!r} "
        f"{body[:300]!r}"
    )
    doc = json.loads(body)
    assert doc == {"routed": "gold-7|z7", "zone": "north", "lvl": "7"}, (
        f"the response template must render the overrides and the client's own zone; got {doc!r}"
    )

    status, body = _signed(ctx, f"{base}?{urllib.parse.urlencode({'lvl': 'x9'})}")
    assert status == 200, f"a second level must route the same way; got {status!r} {body[:300]!r}"
    doc = json.loads(body)
    assert doc == {"routed": "gold-x9|zx9", "zone": "", "lvl": "x9"}, (
        f"the overrides must follow the request's own lvl, with no zone sent; got {doc!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
