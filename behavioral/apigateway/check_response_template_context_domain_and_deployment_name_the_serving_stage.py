"""response-template-context-domain-and-deployment-name-the-serving-stage."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-context-domain-and-deployment-name-the-serving-stage"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_RENDER = (
    '{"domain": "$context.domainName", "prefix": "$context.domainPrefix",'
    ' "deployment": "$context.deploymentId", "owner": "$context.accountId"}'
)

_ID = re.compile(r"[a-z0-9]{6,10}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _gone_ok(undo, *gone: str):
    """A teardown step that treats only the listed not-found codes as already deleted."""

    def step() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return step


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi is paced per account; wait out a 429 a bounded number of times."""
    pause = 2.0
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
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _signed_get(ctx, url: str):
    """(status, text) of one SigV4-signed GET; status None when no answer came back."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    signed = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, headers=dict(signed.headers.items()), method="GET")
    try:
        with urllib.request.urlopen(req, context=_ssl_context(ctx.http_verify), timeout=30) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()
    except (OSError, http.client.HTTPException):
        return None, ""


def _render_until(ctx, url: str, done):
    """GET until ``done(body)`` holds on a 200; raise with the last answer at the deadline."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    status, text = None, ""
    while True:
        status, text = _signed_get(ctx, url)
        if status == 200 and done(json.loads(text)):
            return json.loads(text)
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never rendered the expected body: {status!r} {text[:300]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A response template's $context.domainName is the Host the caller reached, domainPrefix its
    first label, accountId the API owner and deploymentId the deployment the stage serves.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-ctxdomain-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(apigw, a))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="where")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                   statusCode="200", selectionPattern="",
                                   responseTemplates={"application/json": _RENDER})
    first = apigw.create_deployment(restApiId=api_id, stageName="serve")["id"]
    ctx.on_cleanup(_gone_ok(lambda: apigw.delete_stage(restApiId=api_id, stageName="serve"),
                            "NotFoundException"))
    assert _ID.fullmatch(first), f"the first deployment id has {len(first)} characters"

    url = ctx.api_url(api_id, "serve") + "/where"
    host = urllib.parse.urlsplit(url).netloc
    seen = _render_until(ctx, url, lambda b: b.get("deployment") == first)
    assert seen["domain"] == host, (
        f"$context.domainName rendered {seen['domain']!r}; the request was sent to Host {host!r}"
    )
    assert seen["prefix"] == host.split(".")[0], (
        f"$context.domainPrefix rendered {seen['prefix']!r}, not the first label of {host!r}"
    )
    assert seen["owner"] == ctx.account, (
        f"$context.accountId rendered {len(seen['owner'])} characters, not the API owner's account"
    )

    # A new deployment moves the stage: deploymentId follows it while the host stays the same.
    second = apigw.create_deployment(restApiId=api_id, stageName="serve")["id"]
    assert _ID.fullmatch(second), f"the second deployment id has {len(second)} characters"
    assert second != first, "two CreateDeployment calls returned the same deployment id"
    moved = _render_until(ctx, url, lambda b: b.get("deployment") == second)
    assert (moved["domain"], moved["prefix"]) == (seen["domain"], seen["prefix"]), (
        f"the host variables changed with the deployment: {moved!r} after {seen!r}"
    )
    stage = apigw.get_stage(restApiId=api_id, stageName="serve")
    assert stage["deploymentId"] == second == moved["deployment"], (
        f"GetStage names deployment {stage['deploymentId'] == second!r} as current; the stage "
        f"rendered the second deployment: {moved['deployment'] == second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
