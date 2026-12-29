"""method-added-after-deployment-rejected-at-stage-until-redeployed."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "method-added-after-deployment-rejected-at-stage-until-redeployed"
GROUP = "deployment-snapshot"
SERVICES = ["apigateway", "lambda"]

STAGE = "current"
HANDLER_SOURCE = '''
import json


def handler(event, context):
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps({"resource": event.get("resource"),
                                "tag": event["stageVariables"]["tag"]})}
'''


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", HANDLER_SOURCE)
    return buf.getvalue()


def _function(ctx, iam, lam, logs) -> str:
    """A proxy-response function under a role with no permissions; returns its ARN."""
    role = ctx.unique_name("sim2real-xsvc-addrole")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-addfn")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _package()}, Timeout=10,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # a new role is refused until Lambda can assume it
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[a-z-]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}",
        arn), f"CreateFunction answered the ARN {arn!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _proxy_method(apigw, api_id, resource_id, uri):
    apigw.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                          type="AWS_PROXY", integrationHttpMethod="POST", uri=uri)


def _get(ctx, url):
    """A SigV4-signed GET; ``(status, body, error type)``, status None when no answer came."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    try:
        resp = requests.get(url, headers=dict(req.headers.items()), timeout=30,
                            verify=ctx.http_verify)
    except requests.RequestException as exc:
        return None, repr(exc), None
    return resp.status_code, resp.text, resp.headers.get("x-amzn-ErrorType")


def _served(ctx, url):
    """GET ``url`` until it answers 200, bounded while the stage and permission settle."""
    budget = ctx.time_left()
    budget = 120.0 if budget is None else max(5.0, min(120.0, budget - 90.0))
    stop = time.monotonic() + budget
    while True:
        status, body, _ = _get(ctx, url)
        if status == 200:
            return json.loads(body)
        if time.monotonic() > stop:
            raise AssertionError(f"GET {url} never answered 200: last {status!r} {body[:300]!r}")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A resource and method added after a deployment are not served: a signed call to the new path
    gets 404 NotFoundException from the stage until a new deployment to that stage carries them.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-deploy-api.html
    """
    apigw = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_arn = _function(ctx, iam, lam, logs)
    partition = fn_arn.split(":")[1]
    uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
           f"{fn_arn}/invocations")

    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-addapi"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})
    api_id = api["id"]
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi answered the id {api_id!r}"
    root = api["rootResourceId"]
    assert re.fullmatch(r"[a-z0-9]{10}", root), f"the root resource id is {root!r}"
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id),
                             "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="stage-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/*")

    first = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="first")["id"]
    assert re.fullmatch(r"[a-z0-9]{6,10}", first), f"CreateResource answered the id {first!r}"
    _proxy_method(apigw, api_id, first, uri)
    tag = ctx.unique_name("v")
    old_deployment = apigw.create_deployment(restApiId=api_id, stageName=STAGE,
                                             variables={"tag": tag})["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", old_deployment), (
        f"CreateDeployment answered the id {old_deployment!r}")

    base = ctx.api_url(api_id, STAGE).rstrip("/")
    assert _served(ctx, f"{base}/first") == {"resource": "/first", "tag": tag}

    second = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="second")["id"]
    assert re.fullmatch(r"[a-z0-9]{6,10}", second) and second != first, (
        f"CreateResource answered the id {second!r} beside {first!r}")
    _proxy_method(apigw, api_id, second, uri)
    listed = {r["path"] for r in apigw.get_resources(restApiId=api_id)["items"]}
    assert {"/first", "/second"} <= listed, f"API resources are {sorted(listed)!r}"

    # The stage still points at the deployment taken before /second existed.
    for _ in range(3):
        status, body, kind = _get(ctx, f"{base}/second")
        assert (status, kind) == (404, "NotFoundException"), (
            f"undeployed GET /second answered {status!r} {kind!r} {body[:300]!r}")
        assert json.loads(body) == {
            "message": "No method found matching route second for http method GET."}, (
            f"undeployed GET /second body was {body[:300]!r}")
        time.sleep(2)
    stage = apigw.get_stage(restApiId=api_id, stageName=STAGE)
    assert stage["deploymentId"] == old_deployment, (
        f"stage moved to {stage['deploymentId']!r} without a deployment")

    new_deployment = apigw.create_deployment(restApiId=api_id, stageName=STAGE)["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", new_deployment) and new_deployment != old_deployment, (
        f"the redeploy answered the id {new_deployment!r} beside {old_deployment!r}")
    assert _served(ctx, f"{base}/second") == {"resource": "/second", "tag": tag}
    assert _served(ctx, f"{base}/first") == {"resource": "/first", "tag": tag}
    stage = apigw.get_stage(restApiId=api_id, stageName=STAGE)
    assert stage["deploymentId"] == new_deployment, (
        f"stage serves {stage['deploymentId']!r}, expected the new deployment")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
