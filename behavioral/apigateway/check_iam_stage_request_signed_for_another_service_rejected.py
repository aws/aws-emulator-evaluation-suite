"""iam-stage-request-signed-for-another-service-rejected."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-stage-request-signed-for-another-service-rejected"
GROUP = "iam-authorization"
SERVICES = ["apigateway"]

_REPLY = '{"served": "mock"}'


def _signing_keys(ctx) -> Credentials:
    """The run's own key pair, read from the environment the runner hands its tools."""
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's tool environment holds no key pair to sign with"
    return Credentials(key, secret, env.get("AWS_SESSION_TOKEN"))


def _fetch(ctx, url: str, keys: Credentials, scope: str) -> tuple[int, dict, str]:
    """GET ``url`` SigV4-signed for signing name ``scope``: (status, lowercased headers, body)."""
    signed = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(keys, scope, ctx.region).add_auth(signed)
    req = urllib.request.Request(url, method="GET", headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 - https stage URL
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode()


def _served(ctx, url: str, keys: Credentials) -> tuple[int, dict, str]:
    """Poll the correctly signed GET until the new deployment answers 200; raise after 120 s."""
    deadline = time.monotonic() + 120
    while True:
        status, headers, body = _fetch(ctx, url, keys, "execute-api")
        if status == 200:
            return status, headers, body
        if time.monotonic() > deadline:
            raise AssertionError(f"stage never served the signed GET: {status} {body[:200]!r}")
        # a fresh deployment reaches the edge asynchronously
        time.sleep(3)


def _discard_api(apigw, api_id: str) -> None:
    """Delete the REST API, backing off while the account's DeleteRestApi rate is spent."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(min(5 * 2**attempt, 40))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An AWS_IAM stage refuses a request whose SigV4 credential scope names another service,
    and serves the same request signed for execute-api before and after the refusal.
    """
    apigw = ctx.client("apigateway")
    rest = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-iamscope-"),
        description="sim2real signing scope",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = rest["id"]
    ctx.on_cleanup(lambda a=api_id: _discard_api(apigw, a))

    root = rest["rootResourceId"]
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    apigw.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _REPLY},
    )
    stage = "scope"
    apigw.create_deployment(restApiId=api_id, stageName=stage)

    url = ctx.api_url(api_id, stage) + "/"
    keys = _signing_keys(ctx)

    status, _, body = _served(ctx, url, keys)
    assert json.loads(body) == json.loads(_REPLY), f"the signed GET returned {body!r}"

    status, headers, body = _fetch(ctx, url, keys, "lambda")
    refusal = (status, headers.get("x-amzn-errortype"), json.loads(body))
    assert refusal == (
        403,
        "InvalidSignatureException",
        {"message": "Credential should be scoped to correct service: 'execute-api'. "},
    ), (
        f"a GET signed for lambda answered {status} {headers.get('x-amzn-errortype')!r} {body!r}"
    )

    status, _, body = _fetch(ctx, url, keys, "execute-api")
    assert (status, json.loads(body)) == (200, json.loads(_REPLY)), (
        f"the execute-api-signed GET after the refusal answered {status} {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
