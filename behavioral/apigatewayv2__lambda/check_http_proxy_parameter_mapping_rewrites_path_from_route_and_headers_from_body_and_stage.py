"""http-proxy-parameter-mapping-rewrites-path-from-route-and-headers-from-body-and-stage."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-proxy-parameter-mapping-rewrites-path-from-route-and-headers-from-body-and-stage"
GROUP = "parameter-mapping"
SERVICES = ["apigatewayv2", "lambda"]

# The origin echoes the path and the mapped headers it received.
_ECHO = """
import json

def handler(event, context):
    headers = event.get("headers") or {}
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({
            "path": event.get("rawPath"),
            "order": headers.get("x-order"),
            "tier": headers.get("x-tier"),
        }),
    }
"""


def _teardown(undo, *not_found):
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return _run


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _echo_function(ctx):
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = ctx.unique_name("sim2real-pmrole-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": "lambda.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="logs"),
                             "NoSuchEntity"))
    name = ctx.unique_name("sim2real-pmecho-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _ECHO)
    for attempt in range(15):  # a new role is assumable by Lambda only after IAM propagates it
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 14:
                raise
            time.sleep(2)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return name, fn_arn


def _post(ctx, url, body):
    r = requests.post(url, data=json.dumps(body), headers={"content-type": "application/json"},
                      timeout=20, verify=ctx.http_verify)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, r.text


def _until(probe, done, what, budget_s=180):
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last answer {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """HTTP_PROXY request parameter mapping overwrites the backend path from a route path variable
    and appends headers taken from a JSON body field and a stage variable, while an unmapped route
    to the same origin reaches its configured path with none of those headers.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-parameter-mapping.html
    """
    fn_name, fn_arn = _echo_function(ctx)
    agw, lam = ctx.client("apigatewayv2"), ctx.client("lambda")

    origin = agw.create_api(Name=ctx.unique_name("sim2real-pmorigin-"), ProtocolType="HTTP",
                            Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=origin["ApiId"]), "NotFoundException"))
    echo = agw.create_integration(ApiId=origin["ApiId"], IntegrationType="AWS_PROXY",
                                  IntegrationUri=fn_arn, PayloadFormatVersion="2.0")["IntegrationId"]
    agw.create_route(ApiId=origin["ApiId"], RouteKey="ANY /{proxy+}", Target=f"integrations/{echo}")
    agw.create_stage(ApiId=origin["ApiId"], StageName="$default", AutoDeploy=True)
    lam.add_permission(FunctionName=fn_name, StatementId="origin-invoke",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{origin['ApiId']}/*")
    origin_url = ctx.stage_url(origin["ApiEndpoint"], "$default")

    front = agw.create_api(Name=ctx.unique_name("sim2real-pmfront-"), ProtocolType="HTTP",
                           Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=front["ApiId"]), "NotFoundException"))
    mapped = agw.create_integration(
        ApiId=front["ApiId"], IntegrationType="HTTP_PROXY", IntegrationMethod="POST",
        IntegrationUri=f"{origin_url}/configured", PayloadFormatVersion="1.0",
        RequestParameters={
            "overwrite:path": "/rewritten/$request.path.ref",
            "append:header.x-order": "$request.body.id",
            "append:header.x-tier": "$stageVariables.tier",
        },
    )["IntegrationId"]
    plain = agw.create_integration(
        ApiId=front["ApiId"], IntegrationType="HTTP_PROXY", IntegrationMethod="POST",
        IntegrationUri=f"{origin_url}/configured", PayloadFormatVersion="1.0",
    )["IntegrationId"]
    agw.create_route(ApiId=front["ApiId"], RouteKey="POST /orders/{ref}",
                     Target=f"integrations/{mapped}")
    agw.create_route(ApiId=front["ApiId"], RouteKey="POST /plain/{ref}",
                     Target=f"integrations/{plain}")
    stage = "edge"
    agw.create_stage(ApiId=front["ApiId"], StageName=stage, AutoDeploy=True,
                     StageVariables={"tier": "gold"})
    front_url = ctx.stage_url(front["ApiEndpoint"], stage)

    stored = agw.get_integration(ApiId=front["ApiId"], IntegrationId=mapped)["RequestParameters"]
    assert stored == {"overwrite:path": "/rewritten/$request.path.ref",
                      "append:header.x-order": "$request.body.id",
                      "append:header.x-tier": "$stageVariables.tier"}, (
        f"GetIntegration holds RequestParameters {stored!r}"
    )

    want = (200, {"path": "/rewritten/r-17", "order": "ord-42", "tier": "gold"})
    got = _until(lambda: _post(ctx, f"{front_url}/orders/r-17", {"id": "ord-42"}),
                 lambda r: r[0] == 200, "the mapped route serving through the origin")
    assert got == want, f"the mapped route's backend saw {got!r}, expected {want!r}"

    twin = _post(ctx, f"{front_url}/plain/r-17", {"id": "ord-42"})
    assert twin == (200, {"path": "/configured", "order": None, "tier": None}), (
        f"the unmapped twin's backend saw {twin!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
