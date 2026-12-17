"""mock-request-template-base64-body-digest-mismatch-rejected-400."""
from __future__ import annotations

import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-template-base64-body-digest-mismatch-rejected-400"
GROUP = "mapping-template"
SERVICES = ["apigateway"]

# The request template encodes the raw body and routes on it: 200 when it equals the client's
# declared ?b64=, 400 otherwise; the integration responses render what each branch means.
_REQUEST = """#set($enc = $util.base64Encode($input.body))
#if($enc == $input.params('b64'))
{"statusCode": 200}
#else
{"statusCode": 400}
#end"""
_ACCEPTED = '{"accepted": "$input.params(\'b64\')"}'
_REFUSED = '{"message": "payload does not match its declared encoding"}'


def _signed_post(ctx, url: str, payload: bytes):
    """(status, body) of a JSON POST SigV4-signed for execute-api with the run's own credentials."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's environment carried no credentials to sign the call with"
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    req = AWSRequest(method="POST", url=url, data=payload, headers=headers)
    SigV4Auth(Credentials(key, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(req)
    resp = requests.post(url, data=payload, headers=dict(req.headers.items()), timeout=20,
                         verify=ctx.http_verify)
    return resp.status_code, resp.text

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
    """$util.base64Encode($input.body) in a MOCK request template encodes the raw body bytes, so a
    body whose encoding differs from the declared one is refused 400 while the exact bytes pass.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    import base64

    apigw = ctx.client("apigateway")
    base = _mock_api(ctx, apigw, _REQUEST,
                     [("200", None, _ACCEPTED), ("400", "400", _REFUSED)],
                     method="POST", params=("b64",))

    payload = '{"city": "M\u00fcnchen",  "n": 1}'.encode("utf-8")
    declared = base64.b64encode(payload).decode("ascii")

    deadline = time.monotonic() + min(90.0, (ctx.time_left() or 90.0) - 30)
    while True:
        status, body = _signed_post(ctx, _query(base, b64=declared), payload)
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (status, body) == (200, '{"accepted": "' + declared + '"}'), (
        f"the body's own encoding must be accepted; got {status!r} {body[:300]!r}"
    )

    # The same JSON with its double space collapsed: equal as JSON, different bytes.
    reformatted = payload.replace(b",  ", b", ")
    status, body = _signed_post(ctx, _query(base, b64=declared), reformatted)
    assert (status, body) == (400, '{"message": "payload does not match its declared encoding"}'), (
        f"bytes that differ from the declared encoding must be refused 400; got {status!r} "
        f"{body[:300]!r}"
    )

    status, body = _signed_post(
        ctx, _query(base, b64=base64.b64encode(reformatted).decode("ascii")), reformatted)
    assert status == 200, (
        f"the reformatted body under its own encoding must be accepted; got {status!r} {body[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
