"""mapping-template-context-identity-renders-the-signed-caller."""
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

CHECK = "mapping-template-context-identity-renders-the-signed-caller"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_IDENTITY_TEMPLATE = (
    '{"account":"$context.identity.accountId",'
    '"arn":"$context.identity.userArn",'
    '"caller":"$context.identity.caller",'
    '"agent":"$context.identity.userAgent"}'
)


def _teardown(undo, *gone_codes):
    """A cleanup that treats only ``gone_codes`` as already deleted and raises anything else."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _drop_api(apigw, api_id):
    """DeleteRestApi is rate limited per account, so a refusal for rate is retried with backoff."""
    pause = 2.0
    for _ in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"rest api still present after 8 delete attempts (id length {len(api_id)})")


def _mock_get(apigw, api_id, parent_id, part, auth):
    """A GET resource whose MOCK integration answers 200 through the identity template."""
    rid = apigw.create_resource(restApiId=api_id, parentId=parent_id, pathPart=part)["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType=auth)
    apigw.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _IDENTITY_TEMPLATE},
    )


def _signed_headers(ctx, url, agent):
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's environment carried no key pair to sign the stage call with"
    creds = Credentials(key, secret, env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url, headers={"User-Agent": agent})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return dict(req.headers.items())


def _until_served(ctx, url, headers, *, budget_s=180.0):
    """GET until the stage answers 200; a new deployment becomes routable asynchronously."""
    deadline = time.monotonic() + budget_s
    while True:
        reply = requests.get(url, headers=headers, timeout=20, verify=ctx.http_verify)
        if reply.status_code == 200:
            return reply
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url} never answered 200; last {reply.status_code}: {reply.text[:300]!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An integration response template's $context.identity renders the SigV4 caller's account,
    user ARN, principal id and User-Agent on an AWS_IAM method, and renders account, ARN and
    principal id empty on an open one.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-ident-"), description="sim2real identity template",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    _mock_get(apigw, api_id, root, "signed", "AWS_IAM")
    _mock_get(apigw, api_id, root, "open", "NONE")
    stage = "probe"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_stage(restApiId=api_id, stageName=stage), "NotFoundException"))

    base = ctx.api_url(api_id, stage)
    agent = f"identity-probe/{secrets.token_hex(6)}"
    signed_url = f"{base}/signed"
    seen = json.loads(_until_served(ctx, signed_url, _signed_headers(ctx, signed_url, agent)).text)
    assert seen["account"] == ctx.account, (
        f"$context.identity.accountId rendered {len(seen['account'])} chars, not the caller's account"
    )
    assert seen["arn"].startswith(f"arn:aws:iam::{ctx.account}:"), (
        f"$context.identity.userArn did not name an IAM principal of the caller's account "
        f"({len(seen['arn'])} chars)"
    )
    principal = ctx.client("sts").get_caller_identity()["UserId"]
    assert seen["caller"] == principal, (
        f"$context.identity.caller rendered {len(seen['caller'])} chars, not the signing "
        f"principal's id ({len(principal)} chars)"
    )
    assert seen["agent"] == agent, (
        f"$context.identity.userAgent rendered {seen['agent']!r}, expected {agent!r}"
    )

    opened = json.loads(_until_served(ctx, f"{base}/open", {"User-Agent": agent}).text)
    assert (opened["account"], opened["arn"], opened["caller"]) == ("", "", ""), (
        f"an unauthenticated call rendered accountId/userArn/caller of lengths "
        f"{len(opened['account'])}/{len(opened['arn'])}/{len(opened['caller'])}, expected all empty"
    )
    assert opened["agent"] == agent, (
        f"$context.identity.userAgent on the open method rendered {opened['agent']!r}, "
        f"expected {agent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
