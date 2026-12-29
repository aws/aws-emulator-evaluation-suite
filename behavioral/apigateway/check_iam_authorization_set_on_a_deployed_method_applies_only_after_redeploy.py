"""iam-authorization-set-on-a-deployed-method-applies-only-after-redeploy."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-authorization-set-on-a-deployed-method-applies-only-after-redeploy"
GROUP = "deployment"
SERVICES = ["apigateway"]

# The MOCK backend reports which deployment the stage served the call from.
REPLY = '{"path": "$context.resourcePath", "deployment": "$context.deploymentId"}'


def _shaped(value: str, width: int, what: str) -> str:
    """``value`` after asserting API Gateway's lowercase alphanumeric id form of ``width`` characters:
    10 for a REST API, 6 for a child resource or a deployment."""
    assert isinstance(value, str) and re.fullmatch(f"[a-z0-9]{{{width}}}", value), (
        f"{what} must be a {width}-character lowercase alphanumeric id, got {value!r}"
    )
    return value


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so a refusal for rate waits and tries again."""
    pause = 2.0
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _get(ctx, url: str, headers: dict | None = None):
    """(status, body text, header map) of one GET; status None when no answer came back."""
    req = urllib.request.Request(url, method="GET", headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8"), dict(resp.headers)
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8"), dict(err.headers)
    except (urllib.error.URLError, OSError):
        return None, "", {}


def _sigv4_headers(ctx, url: str) -> dict:
    """Headers that sign a GET of ``url`` for execute-api with the run's own credentials."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return dict(req.headers.items())


def _until(ctx, url: str, done, what: str, signed: bool = False):
    """Repeat the GET until ``done(status, body)`` holds: a deployment reaches the stage
    asynchronously."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    last = None
    while True:
        headers = _sigv4_headers(ctx, url) if signed else None
        status, body, hdrs = _get(ctx, url, headers)
        if done(status, body):
            return body, hdrs
        last = (status, body[:200])
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: never answered as expected, last answer was {last!r}")
        time.sleep(2.0)


def _summary(apigw, api_id: str, deployment_id: str) -> dict:
    """The method snapshot a deployment holds for GET /ledger."""
    dep = apigw.get_deployment(restApiId=api_id, deploymentId=deployment_id, embed=["apisummary"])
    return dep["apiSummary"]["/ledger"]["GET"]


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Switching a deployed method to AWS_IAM leaves the stage serving unsigned callers from the old
    deployment; only a new deployment makes the stage refuse them and serve only signed calls.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/updating-api.html
    """
    apigw = ctx.client("apigateway")
    api_name = ctx.unique_name("sim2real-iamredeploy-")
    api = apigw.create_rest_api(
        name=api_name,
        description="sim2real method authorization redeploy",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(_teardown(lambda: _drop_api(apigw, api_id), "NotFoundException"))
    _shaped(api_id, 10, "CreateRestApi's id")

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="ledger")["id"]
    _shaped(res, 6, "CreateResource's id")
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": REPLY},
    )

    stage = "live"
    first = _shaped(
        apigw.create_deployment(restApiId=api_id, stageName=stage)["id"], 6, "the first deployment id"
    )
    url = f"{ctx.rest_api_url(api_id, stage)}/ledger"

    body, _ = _until(ctx, url, lambda st, _b: st == 200, "the unsigned GET on the NONE method")
    assert json.loads(body) == {"path": "/ledger", "deployment": first}, (
        f"the first deployment must serve the unsigned GET, got {body!r}"
    )

    apigw.update_method(
        restApiId=api_id, resourceId=res, httpMethod="GET",
        patchOperations=[{"op": "replace", "path": "/authorizationType", "value": "AWS_IAM"}],
    )
    live = apigw.get_method(restApiId=api_id, resourceId=res, httpMethod="GET")
    assert live["authorizationType"] == "AWS_IAM", (
        f"GetMethod must read back AWS_IAM after the update, got {live['authorizationType']!r}"
    )
    held = _summary(apigw, api_id, first)
    assert held["authorizationType"] == "NONE", (
        f"the existing deployment's snapshot must keep authorizationType NONE, got {held!r}"
    )
    pointer = apigw.get_stage(restApiId=api_id, stageName=stage)["deploymentId"]
    assert pointer == first, "the stage must still point at the first deployment"

    # The stage keeps serving the old snapshot: repeated unsigned calls all succeed from it.
    for n in range(3):
        status, body, _ = _get(ctx, url)
        assert status == 200 and json.loads(body) == {"path": "/ledger", "deployment": first}, (
            f"unsigned call {n + 1} before the redeploy must be served by the first deployment, "
            f"got {(status, body)!r}"
        )

    second = _shaped(
        apigw.create_deployment(restApiId=api_id, stageName=stage)["id"], 6, "the second deployment id"
    )
    assert second != first, "the redeploy must mint a new deployment id"
    assert _summary(apigw, api_id, second)["authorizationType"] == "AWS_IAM", (
        "the new deployment's snapshot must carry authorizationType AWS_IAM"
    )

    body, hdrs = _until(ctx, url, lambda st, _b: st == 403, "the unsigned GET after the redeploy")
    assert json.loads(body) == {"message": "Missing Authentication Token"}, (
        f"an unsigned GET to the AWS_IAM method must be refused with Missing Authentication "
        f"Token, got {body!r}"
    )
    error_type = {k.lower(): v for k, v in hdrs.items()}.get("x-amzn-errortype")
    assert error_type == "MissingAuthenticationTokenException", (
        f"the refusal must name MissingAuthenticationTokenException, got {error_type!r}"
    )

    body, _ = _until(
        ctx, url, lambda st, b: st == 200 and second in b, "the signed GET from the new deployment",
        signed=True,
    )
    assert json.loads(body) == {"path": "/ledger", "deployment": second}, (
        f"a signed GET must be served by the new deployment, got {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
