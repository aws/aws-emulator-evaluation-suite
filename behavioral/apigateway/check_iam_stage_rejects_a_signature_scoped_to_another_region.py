"""iam-stage-rejects-a-signature-scoped-to-another-region."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-stage-rejects-a-signature-scoped-to-another-region"
GROUP = "iam-authorization"
SERVICES = ["apigateway"]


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


def _signed_get(ctx, url, scope_region):
    """GET ``url`` with a SigV4 signature whose credential scope names ``scope_region``."""
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's environment carried no key pair to sign the stage call with"
    req = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(Credentials(key, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              scope_region).add_auth(req)
    return requests.get(url, headers=dict(req.headers.items()), timeout=20, verify=ctx.http_verify)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An AWS_IAM method refuses a valid signature whose credential scope names another Region
    with 403 and no integration output, while the same call scoped to the stage's Region passes.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-control-access-using-iam-policies-to-invoke-api.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-scope-"), description="sim2real signature scope",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="vault")["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"vault":"opened"}'},
    )
    stage = "guarded"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_stage(restApiId=api_id, stageName=stage), "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/vault"
    # A Region other than the stage's: the subject is the mismatched credential scope.
    foreign = "us-east-2" if ctx.region == "us-east-1" else "us-east-1"

    deadline = time.monotonic() + 180
    while True:
        control = _signed_get(ctx, url, ctx.region)
        if control.status_code == 200:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the correctly scoped call never passed; last {control.status_code}: "
                f"{control.text[:300]!r}"
            )
        time.sleep(2)
    assert json.loads(control.text) == {"vault": "opened"}, (
        f"the correctly scoped call returned {control.text!r}, expected the mock output"
    )

    refused = _signed_get(ctx, url, foreign)
    expected = {"message": "Credential should be scoped to a valid region. "}
    assert (refused.status_code, json.loads(refused.text)) == (403, expected), (
        f"a signature scoped to {foreign} gave {refused.status_code} {refused.text!r}; "
        f"expected 403 {expected!r}"
    )
    assert refused.headers.get("x-amzn-ErrorType") == "InvalidSignatureException", (
        f"the refusal's x-amzn-ErrorType was {refused.headers.get('x-amzn-ErrorType')!r}"
    )

    again = _signed_get(ctx, url, ctx.region)
    assert (again.status_code, json.loads(again.text)) == (200, {"vault": "opened"}), (
        f"re-signing for {ctx.region} after the refusal gave {again.status_code} {again.text!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
