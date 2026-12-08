"""path-value-past-method-arn-length-refused-with-414."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "path-value-past-method-arn-length-refused-with-414"
GROUP = "request-limits"
SERVICES = ["apigateway"]

# The documented bound on a method ARN, in bytes, that a path parameter value counts toward.
_ARN_LIMIT = 1600
_TOO_LONG = (414, "RequestURITooLongException", "Request URI too long")


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _signing_credentials(ctx):
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's environment carried no key pair to sign execute-api calls"
    return Credentials(key, secret, env.get("AWS_SESSION_TOKEN"))


def _call(ctx, url, creds=None):
    """GET url, SigV4-signed for execute-api when creds are given; (status, error type, body)."""
    headers = {"Accept": "application/json"}
    if creds is not None:
        signed = AWSRequest(method="GET", url=url, headers=headers)
        SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
        headers = dict(signed.headers.items())
    resp = requests.get(url, headers=headers, verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.headers.get("x-amzn-ErrorType", ""), resp.text


def _refusal(status, error_type, body):
    """(status, error type without its namespace suffix, message) of an execute-api refusal."""
    try:
        message = json.loads(body).get("message")
    except ValueError:
        message = body
    return status, error_type.split(":")[0], message


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """On an IAM-authorized method, a path value whose method ARN is exactly 1600 bytes is served,
    and one byte more is refused 414 before authentication, signed or not.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-arnlen-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = ag.create_resource(restApiId=api_id, parentId=root, pathPart="{segment}")["id"]
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                  authorizationType="AWS_IAM")
    ag.put_integration(restApiId=api_id, resourceId=leaf, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"seen": $input.params(\'segment\').length()}'},
    )
    stage = "limits"
    ag.create_deployment(restApiId=api_id, stageName=stage, description="sim2real arn bound")
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName=stage),
                             "NotFoundException"))

    creds = _signing_credentials(ctx)
    base = ctx.rest_api_url(api_id, stage)
    # The method ARN the value is counted in: arn:aws:execute-api:<region>:<account>:<api>/<stage>/GET/<value>
    arn_prefix = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/{stage}/GET/"
    at_limit = "m" * (_ARN_LIMIT - len(arn_prefix))
    over_limit = at_limit + "m"

    # A new API's host resolves and its stage serves only once both have propagated: poll the
    # short value, waiting through a name that does not resolve yet.
    deadline = time.monotonic() + _budget_s(ctx, 180)
    while True:
        try:
            status, _, body = _call(ctx, f"{base}/warm", creds)
        except requests.exceptions.ConnectionError as exc:
            status, body = None, repr(exc)
        if status == 200:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the signed GET on the new stage never served: {status} {body!r}")
        time.sleep(2)
    assert json.loads(body) == {"seen": 4}, f"the integration saw an unexpected value: {body!r}"

    status, _, body = _call(ctx, f"{base}/{at_limit}", creds)
    assert status == 200, f"a method ARN of exactly {_ARN_LIMIT} bytes was not served: {status} {body!r}"
    assert json.loads(body) == {"seen": len(at_limit)}, (
        f"the integration should see the {len(at_limit)}-byte value whole, got {body!r}"
    )

    got = _refusal(*_call(ctx, f"{base}/{over_limit}", creds))
    assert got == _TOO_LONG, (
        f"a signed request one byte past the {_ARN_LIMIT}-byte method ARN gave {got!r}, "
        f"expected {_TOO_LONG!r}"
    )

    got = _refusal(*_call(ctx, f"{base}/{over_limit}"))
    assert got == _TOO_LONG, (
        f"an unsigned request one byte past the bound should be refused on length before "
        f"authentication, got {got!r}"
    )

    got = _refusal(*_call(ctx, f"{base}/{at_limit}"))
    assert got == (403, "MissingAuthenticationTokenException", "Missing Authentication Token"), (
        f"an unsigned request at the bound should reach authentication and be refused there, "
        f"got {got!r}"
    )

    # The refusals leave the method serving: the identical signed value at the bound still works.
    status, _, body = _call(ctx, f"{base}/{at_limit}", creds)
    assert (status, json.loads(body) if status == 200 else body) == (200, {"seen": len(at_limit)}), (
        f"the signed value at the bound stopped being served after the refusals: {status} {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
