"""http-api-authorizer-payload-format-3-0-rejected-1-0-and-2-0-shape-the-event."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-authorizer-payload-format-3-0-rejected-1-0-and-2-0-shape-the-event"
GROUP = "lambda-authorizer"
SERVICES = ["apigatewayv2", "lambda"]

_TAG = {"sim2real": "authorizer-payload-format"}
_HEADER = "x-format-probe"

# Authorizer and integration in one function. As the authorizer it reports which payload
# format it was handed; as the integration it returns the authorizer context it received.
_SOURCE = '''
import json


def handler(event, context):
    if event.get("type") == "REQUEST":
        if "routeArn" in event:
            arn_field = "routeArn"
        elif "methodArn" in event:
            arn_field = "methodArn"
        else:
            arn_field = "none"
        seen = {"format": str(event.get("version")), "arnField": arn_field}
        if event.get("version") == "2.0":
            return {"isAuthorized": True, "context": seen}
        return {
            "principalId": "format-probe",
            "policyDocument": {"Version": "2012-10-17", "Statement": [{
                "Action": "execute-api:Invoke", "Effect": "Allow",
                "Resource": event["methodArn"]}]},
            "context": seen,
        }
    authorizer = (event.get("requestContext") or {}).get("authorizer") or {}
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps(authorizer)}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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


def _until(read, ok, *, budget_s: float, what: str, pause_s: float = 2.0):
    """Repeat ``read()`` until ``ok(value)``; raise naming the last value past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last {value!r}")
        time.sleep(pause_s)


def _refused(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _function(ctx) -> str:
    """Create the check's own function and execution role; return the function ARN."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-authfmt-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    write_logs = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="write-logs",
                        PolicyDocument=json.dumps(write_logs))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-logs"), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("main.py", _SOURCE)

    def create():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=10, Tags=_TAG)
        except ClientError as exc:
            # A fresh execution role is not assumable at once (IAM propagation).
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    arn = _until(create, lambda r: r is not None, budget_s=120, pause_s=2,
                 what="CreateFunction accepting the new role")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _until(lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s == "Active", budget_s=120, what="function Active")
    return arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An HTTP API Lambda authorizer with payload format 3.0 is refused and not stored, while 1.0
    and 2.0 are accepted and each hands the function its own event shape (methodArn vs routeArn).

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-lambda-authorizer.html
    """
    v2, lam = ctx.client("apigatewayv2"), ctx.client("lambda")
    fn_arn = _function(ctx)
    api = v2.create_api(Name=ctx.unique_name("sim2real-xsvc-authfmt-"), ProtocolType="HTTP",
                        Tags=_TAG)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="http-api-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    base = {"ApiId": api_id, "AuthorizerType": "REQUEST", "AuthorizerUri": uri,
            "IdentitySource": [f"$request.header.{_HEADER}"]}

    got = _refused(lambda: v2.create_authorizer(
        Name="format-three", AuthorizerPayloadFormatVersion="3.0", **base))
    want = ("BadRequestException", "AuthorizerPayloadFormatVersion 3.0 is not supported")
    assert got == want, f"CreateAuthorizer with payload format 3.0 answered {got!r}, want {want!r}"
    stored = [a["Name"] for a in v2.get_authorizers(ApiId=api_id)["Items"]]
    assert stored == [], f"the refused authorizer is listed anyway: {stored!r}"

    # The legal neighbours: the same request at 1.0 and at 2.0 is accepted.
    one = v2.create_authorizer(Name="format-one", AuthorizerPayloadFormatVersion="1.0", **base)
    two = v2.create_authorizer(Name="format-two", AuthorizerPayloadFormatVersion="2.0",
                               EnableSimpleResponses=True, **base)
    formats = {a["Name"]: a.get("AuthorizerPayloadFormatVersion")
               for a in v2.get_authorizers(ApiId=api_id)["Items"]}
    assert formats == {"format-one": "1.0", "format-two": "2.0"}, (
        f"GetAuthorizers lists {formats!r}, want format-one at 1.0 and format-two at 2.0")

    integ = v2.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
                                  PayloadFormatVersion="2.0")["IntegrationId"]
    for path, authorizer in (("/one", one), ("/two", two)):
        v2.create_route(ApiId=api_id, RouteKey=f"GET {path}", Target=f"integrations/{integ}",
                        AuthorizationType="CUSTOM", AuthorizerId=authorizer["AuthorizerId"])
    v2.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    url = ctx.stage_url(api["ApiEndpoint"], "$default")

    def fetch(path: str):
        resp = requests.get(f"{url}{path}", headers={_HEADER: "present"}, timeout=30,
                            verify=ctx.http_verify)
        return resp.status_code, resp.text

    # The auto-deployed stage and the new invoke grant take a moment to serve.
    seen = {}
    for path in ("/one", "/two"):
        status, body = _until(lambda p=path: fetch(p), lambda r: r[0] == 200, budget_s=120,
                              what=f"GET {path} answering 200")
        seen[path] = json.loads(body).get("lambda")
    assert seen["/one"] == {"format": "1.0", "arnField": "methodArn"}, (
        f"the 1.0 authorizer reported {seen['/one']!r}, want format 1.0 with a methodArn")
    assert seen["/two"] == {"format": "2.0", "arnField": "routeArn"}, (
        f"the 2.0 authorizer reported {seen['/two']!r}, want format 2.0 with a routeArn")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
