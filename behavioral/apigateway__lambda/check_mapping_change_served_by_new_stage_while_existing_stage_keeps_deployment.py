"""mapping-change-served-by-new-stage-while-existing-stage-keeps-deployment."""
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

CHECK = "mapping-change-served-by-new-stage-while-existing-stage-keeps-deployment"
GROUP = "deployment-snapshot"
SERVICES = ["apigateway", "lambda"]

EARLY_STAGE = "blue"
LATE_STAGE = "green"
ECHO_SOURCE = '''
def handler(event, context):
    return {"edition": event.get("edition"), "seen": sorted(event)}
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


def _echo_zip() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("echo.py", ECHO_SOURCE)
    return data.getvalue()


def _echo_function(ctx, iam, lam, logs) -> str:
    """A function returning the field the mapping template sets; returns its ARN."""
    role = ctx.unique_name("sim2real-xsvc-maprole")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fname = ctx.unique_name("sim2real-xsvc-mapfn")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fname}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fname, Runtime="python3.13", Role=role_arn,
                Handler="echo.handler", Code={"ZipFile": _echo_zip()}, Timeout=10,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # a new role is refused until Lambda can assume it
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fname),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[a-z-]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fname)}",
        arn), f"CreateFunction answered the ARN {arn!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fname, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _signed_get(ctx, url):
    """``(status, text)`` of a SigV4-signed GET; status None when the stage gave no answer."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    try:
        resp = requests.get(url, headers=dict(req.headers.items()), timeout=30,
                            verify=ctx.http_verify)
    except requests.RequestException as exc:
        return None, repr(exc)
    return resp.status_code, resp.text


def _edition(ctx, url):
    """The ``edition`` the stage's mapping hands the function, once ``url`` answers 200."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 90.0))
    stop = time.monotonic() + cap
    while True:
        status, text = _signed_get(ctx, url)
        if status == 200:
            return json.loads(text)["edition"]
        if time.monotonic() > stop:
            raise AssertionError(f"GET {url} never answered 200: last {status!r} {text[:300]!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A changed request mapping reaches clients only through a deployment: a new stage serves it,
    the existing stage keeps its own deployment's mapping until it is pointed at the new one.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-deploy-api.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-stages.html
    """
    apigw = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_arn = _echo_function(ctx, iam, lam, logs)
    partition = fn_arn.split(":")[1]

    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-mapapi"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})
    api_id = api["id"]
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi answered the id {api_id!r}"
    root = api["rootResourceId"]
    assert re.fullmatch(r"[a-z0-9]{10}", root), f"the root resource id is {root!r}"
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id),
                             "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="mapped-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/echo")

    echo = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="echo")["id"]
    assert re.fullmatch(r"[a-z0-9]{6,10}", echo), f"CreateResource answered the id {echo!r}"
    apigw.put_method(restApiId=api_id, resourceId=echo, httpMethod="GET",
                     authorizationType="AWS_IAM")
    before, after = ctx.unique_name("e1"), ctx.unique_name("e2")
    apigw.put_integration(
        restApiId=api_id, resourceId=echo, httpMethod="GET", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
            f"{fn_arn}/invocations",
        requestTemplates={"application/json": json.dumps({"edition": before})})
    apigw.put_method_response(restApiId=api_id, resourceId=echo, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=echo, httpMethod="GET",
                                   statusCode="200", responseTemplates={"application/json": ""})
    early = apigw.create_deployment(restApiId=api_id, stageName=EARLY_STAGE)["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", early), f"CreateDeployment answered the id {early!r}"

    early_url = ctx.api_url(api_id, EARLY_STAGE).rstrip("/") + "/echo"
    assert _edition(ctx, early_url) == before, "the deployed mapping did not reach the function"

    apigw.update_integration(restApiId=api_id, resourceId=echo, httpMethod="GET",
                             patchOperations=[{
                                 "op": "replace",
                                 "path": "/requestTemplates/application~1json",
                                 "value": json.dumps({"edition": after})}])
    stored = apigw.get_integration(restApiId=api_id, resourceId=echo, httpMethod="GET")
    assert json.loads(stored["requestTemplates"]["application/json"]) == {"edition": after}, (
        f"the integration holds {stored['requestTemplates']!r}")

    late = apigw.create_deployment(restApiId=api_id, stageName=LATE_STAGE)["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", late) and late != early, (
        f"the second deployment answered the id {late!r} beside {early!r}")
    late_url = ctx.api_url(api_id, LATE_STAGE).rstrip("/") + "/echo"
    assert _edition(ctx, late_url) == after, "the new stage does not serve the changed mapping"
    for _ in range(3):
        held = _edition(ctx, early_url)
        assert held == before, f"the existing stage serves {held!r} without being redeployed"
        time.sleep(2)
    stages = {s["stageName"]: s["deploymentId"]
              for s in apigw.get_stages(restApiId=api_id)["item"]}
    assert stages == {EARLY_STAGE: early, LATE_STAGE: late}, f"stages point at {stages!r}"

    apigw.update_stage(restApiId=api_id, stageName=EARLY_STAGE, patchOperations=[
        {"op": "replace", "path": "/deploymentId", "value": late}])
    stop = time.monotonic() + 120
    while (moved := _edition(ctx, early_url)) != after:
        assert time.monotonic() < stop, f"the repointed stage still serves {moved!r}"
        time.sleep(2)
    assert _edition(ctx, late_url) == after, "the new stage stopped serving the changed mapping"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
