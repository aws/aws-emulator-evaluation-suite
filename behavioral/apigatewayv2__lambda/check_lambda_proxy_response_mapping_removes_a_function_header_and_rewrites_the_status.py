"""lambda-proxy-response-mapping-removes-a-function-header-and-rewrites-the-status."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-proxy-response-mapping-removes-a-function-header-and-rewrites-the-status"
GROUP = "parameter-mapping"
SERVICES = ["apigatewayv2", "lambda"]

_BAD_KEY = ("Invalid mapping expression specified: Validation Result: warnings : [], "
            "errors : [Status Code 199 is not valid.]")

# The function answers 200 with two headers of its own.
_ECHO = """
def handler(event, context):
    return {
        "statusCode": 200,
        "headers": {"content-type": "text/plain", "x-secret": "hush", "x-kept": "stays"},
        "body": "from-function",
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
    role = ctx.unique_name("sim2real-rmrole-")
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
    name = ctx.unique_name("sim2real-rmfn-")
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


def _get(ctx, url):
    r = requests.get(url, timeout=20, verify=ctx.http_verify)
    h = {k.lower(): v for k, v in r.headers.items()}
    return r.status_code, h.get("x-secret"), h.get("x-kept"), h.get("x-mapped"), r.text


def _until(probe, done, what, budget_s=180):
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last answer {got!r}")
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Response parameter mapping on an AWS_PROXY route removes a header the function set, rewrites
    200 to 202 and appends a header, while an unmapped twin route keeps the function's answer; a
    mapping keyed by a status outside 200-599 is refused at CreateIntegration.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-parameter-mapping.html
    """
    fn_name, fn_arn = _echo_function(ctx)
    agw, lam = ctx.client("apigatewayv2"), ctx.client("lambda")
    api = agw.create_api(Name=ctx.unique_name("sim2real-rmapi-"), ProtocolType="HTTP",
                         Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(FunctionName=fn_name, StatementId="api-invoke",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")

    refused = _refusal(lambda: agw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
        PayloadFormatVersion="2.0",
        ResponseParameters={"199": {"overwrite:statuscode": "202"}}))
    assert refused == ("BadRequestException", _BAD_KEY), (
        f"a response mapping keyed by status 199 answered {refused!r}"
    )
    assert agw.get_integrations(ApiId=api_id).get("Items", []) == [], (
        "the refused integration is listed anyway"
    )

    mapped = agw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
        PayloadFormatVersion="2.0",
        ResponseParameters={"200": {"remove:header.x-secret": "''",
                                    "overwrite:statuscode": "202",
                                    "append:header.x-mapped": "yes"}},
    )["IntegrationId"]
    plain = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
                                   PayloadFormatVersion="2.0")["IntegrationId"]
    agw.create_route(ApiId=api_id, RouteKey="GET /mapped", Target=f"integrations/{mapped}")
    agw.create_route(ApiId=api_id, RouteKey="GET /plain", Target=f"integrations/{plain}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    url = ctx.stage_url(api["ApiEndpoint"], "$default")

    twin = _until(lambda: _get(ctx, f"{url}/plain"), lambda r: r[0] == 200,
                  "the unmapped route serving the function")
    assert twin == (200, "hush", "stays", None, "from-function"), f"the unmapped route answered {twin!r}"
    got = _until(lambda: _get(ctx, f"{url}/mapped"), lambda r: r[0] != 404,
                 "the mapped route serving the function")
    assert got == (202, None, "stays", "yes", "from-function"), (
        f"the mapped route answered {got!r}; expected 202 without x-secret, with x-mapped"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
