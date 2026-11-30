"""apigw-proxy-event-querystring-full-mapping."""
from __future__ import annotations

import json
import textwrap
import time
import urllib.parse
import urllib.request
import urllib.error
import zipfile
from io import BytesIO

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-proxy-event-querystring-full-mapping"
GROUP = "request-mapping"
SERVICES = ["apigateway", "iam", "lambda", "logs"]

_ECHO_HANDLER = textwrap.dedent(
    """
    import json


    def lambda_handler(event, context):
        return {
            "statusCode": 200,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({
                "queryStringParameters": event.get("queryStringParameters"),
                "multiValueQueryStringParameters": event.get("multiValueQueryStringParameters"),
            }),
        }
    """
)

_THROTTLE = ("TooManyRequestsException",)


@tags(
    "axis:happy-path",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
    "cap:c1",
)
def run(ctx) -> None:
    """A REST API AWS_PROXY integration's query string mapping, graded on BOTH
    queryStringParameters and multiValueQueryStringParameters for every shape: absent, a
    valueless name, a repeated name, and a percent-escaped name and value.
    """
    fn_name, fn_arn = _create_echo_function(ctx)
    api_id, root_id = _create_rest_api(ctx)
    ag = ctx.client("apigateway")
    resource_id = _call(ag.create_resource, restApiId=api_id, parentId=root_id,
                        pathPart="echo")["id"]
    integration_uri = (f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                       f"{fn_arn}/invocations")
    _call(ag.put_method, restApiId=api_id, resourceId=resource_id, httpMethod="GET",
         authorizationType="NONE")
    _call(ag.put_integration, restApiId=api_id, resourceId=resource_id, httpMethod="GET",
         type="AWS_PROXY", integrationHttpMethod="POST", uri=integration_uri)
    source_arn = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*/echo"
    ctx.client("lambda").add_permission(
        FunctionName=fn_name, StatementId="apigw-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com", SourceArn=source_arn)
    stage = _deploy_stage(ctx, api_id)
    base_url = f"{ctx.rest_api_url(api_id, stage)}/echo"

    _assert_mapping(
        base_url, "",
        expected_single=None, expected_multi=None,
    )
    _assert_mapping(
        base_url, "?x=",
        expected_single={"x": ""}, expected_multi={"x": [""]},
    )
    _assert_mapping(
        base_url, "?x=1&x=",
        expected_single={"x": ""}, expected_multi={"x": ["1", ""]},
    )
    _assert_mapping(
        base_url, "?a&b=1",
        expected_single={"a": "", "b": "1"}, expected_multi={"a": [""], "b": ["1"]},
    )
    _assert_mapping(
        base_url, "?filter%5Bstatus%5D=open",
        expected_single={"filter[status]": "open"}, expected_multi={"filter[status]": ["open"]},
    )
    _assert_mapping(
        base_url, "?q=a%20b%2Bc",
        expected_single={"q": "a b+c"}, expected_multi={"q": ["a b+c"]},
    )


def _assert_mapping(base_url, query_suffix, *, expected_single, expected_multi):
    """GET base_url+query_suffix and assert both proxy-event query maps, polling past the
    stage/permission propagation window on a non-200 or a connection error."""
    event = _invoke(base_url + query_suffix)
    got_single = event.get("queryStringParameters")
    got_multi = event.get("multiValueQueryStringParameters")
    assert got_single == expected_single, (
        f"GET {query_suffix!r}: expected queryStringParameters {expected_single!r}, "
        f"got {got_single!r}"
    )
    assert got_multi == expected_multi, (
        f"GET {query_suffix!r}: expected multiValueQueryStringParameters {expected_multi!r}, "
        f"got {got_multi!r}"
    )


def _invoke(url, *, timeout_s=150.0, interval_s=3.0):
    """Poll a GET to url until it answers 200, then return the decoded proxy event."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 - fixed https
                status, text = resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            status, text = exc.code, exc.read().decode(errors="replace")
        except OSError as exc:
            status, text = None, repr(exc)
        if status == 200:
            return json.loads(text)
        last = (status, text)
        if time.monotonic() >= deadline:
            raise AssertionError(f"GET {url} never answered 200 within {timeout_s}s; last={last!r}")
        time.sleep(interval_s)


def _call(fn, **kwargs):
    """Call an apigateway control-plane operation, retrying only its mutation throttle."""
    for attempt in range(10):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in _THROTTLE or attempt == 9:
                raise
            time.sleep(min(4.0, 0.3 * (2 ** attempt)))
    raise AssertionError("unreachable")


def _invoke_policy(ctx):
    """A resource policy admitting execute-api:Invoke only from the runner's own addresses."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
            "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}},
        }],
    })


def _create_rest_api(ctx):
    ag = ctx.client("apigateway")
    name = ctx.unique_name("sim2real-apigw-qsmap-")
    api_id = _call(ag.create_rest_api, name=name, description=f"sim2real {CHECK}",
                   endpointConfiguration={"types": ["REGIONAL"]},
                   policy=_invoke_policy(ctx),
                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(ag, api_id))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    return api_id, root_id


def _delete_rest_api(ag, api_id):
    deadline = time.monotonic() + 120.0
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "NotFoundException":
                return
            if code not in _THROTTLE or time.monotonic() >= deadline:
                raise
            time.sleep(5.0)


def _deploy_stage(ctx, api_id):
    ag = ctx.client("apigateway")
    stage = "s" + ctx.unique_name("")
    deployment_id = _call(ag.create_deployment, restApiId=api_id)["id"]
    _call(ag.create_stage, restApiId=api_id, stageName=stage, deploymentId=deployment_id)
    ctx.on_cleanup(lambda: _call(ag.delete_stage, restApiId=api_id, stageName=stage))
    return stage


def _delete_role(iam, role_name):
    for policy_name in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
        iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
    iam.delete_role(RoleName=role_name)


def _reap_log_group(logs, group_name, *, reads=3, interval_s=5.0, budget_s=180.0):
    """Delete group_name until `reads` consecutive reads find it absent, tolerating a late
    flush recreating it right after a delete."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=group_name)["logGroups"]
        if any(g["logGroupName"] == group_name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=group_name)
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group_name} kept reappearing after delete")
            time.sleep(interval_s)


def _create_echo_function(ctx):
    """A Lambda execution role (log permissions only) and a python3.12 function that echoes
    back both proxy-event query maps as its JSON body. The log-group reap is registered
    before the function create so LIFO runs it after the function delete."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-apigw-qsmap-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Path="/sim2real/",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="logs",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": "arn:aws:logs:*:*:*",
            }],
        }),
    )
    fn_name = ctx.unique_name("sim2real-apigw-qsmap-fn-")
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", _ECHO_HANDLER)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    deadline = time.monotonic() + 90.0
    while True:
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.12", Role=role_arn,
                Handler="lambda_function.lambda_handler", Code={"ZipFile": buf.getvalue()},
                Timeout=15, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A brand-new role is not immediately assumable by Lambda.
            if (exc.response.get("Error", {}).get("Code") != "InvalidParameterValueException"
                    or time.monotonic() >= deadline):
                raise
            time.sleep(3.0)
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=fn_name))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    return fn_name, fn_arn


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
