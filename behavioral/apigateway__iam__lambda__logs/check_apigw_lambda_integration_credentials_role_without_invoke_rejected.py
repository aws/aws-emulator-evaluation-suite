"""apigw-lambda-integration-credentials-role-without-invoke-rejected."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import uuid
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-lambda-integration-credentials-role-without-invoke-rejected"
GROUP = "integration-credentials"
SERVICES = ["apigateway", "iam", "lambda", "logs"]

_SOURCE = """
def handler(event, context):
    print("marker " + event["marker"])
    return {"marker": event["marker"]}
"""


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _allow(action, resource: str) -> str:
    return json.dumps({"Version": "2012-10-17",
                       "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]})


def _ignore_missing(fn, *codes: str):
    """A cleanup running ``fn``; only the resource's own not-found codes mean it is already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so a throttled delete backs off and tries again."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _reap_group(logs, group: str, *, budget_s: float = 90.0) -> None:
    """Delete the log group until three reads in a row find it absent; a late flush can recreate it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(4)


def _role(ctx, iam, name: str, service: str) -> str:
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_ignore_missing(drop, "NoSuchEntity"))
    return arn


def _archive(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _tls(ctx):
    """The TLS context ``ctx.http_verify`` asks for."""
    verify = ctx.http_verify
    if verify is False:
        plain = ssl.create_default_context()
        plain.check_hostname = False
        plain.verify_mode = ssl.CERT_NONE
        return plain
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url: str, marker: str):
    """A signed execute-api POST of {"marker": ...}; (status, lower-cased headers, text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    payload = json.dumps({"marker": marker}).encode("utf-8")
    req = AWSRequest(method="POST", url=url, data=payload,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, data=payload, method="POST", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read().decode()


def _until_ok(ctx, url: str, what: str):
    """POST fresh markers until one is served with 200 (stage DNS, IAM propagation); 12 tries."""
    last = None
    for attempt in range(12):
        marker = uuid.uuid4().hex
        try:
            last = _post(ctx, url, marker)
        except urllib.error.URLError as err:
            last = ("unreachable", {}, str(err))
        if last[0] == 200:
            return marker, last
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"{what} never answered 200; last answer {last!r}")


def _logged(logs, group: str, marker: str) -> list:
    """Log events of ``group`` that carry ``marker``."""
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, filterPattern=f'"{marker}"')
    return [e["message"] for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """When the integration's credentials role may not invoke the function, Lambda refuses the
    invoke and the client gets a 500 with the function never run; granting the action serves it.
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-cred-")
    group = f"/aws/lambda/{name}"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_group(logs, group))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"

    exec_role = _role(ctx, iam, f"{name}-fn", "lambda.amazonaws.com")
    iam.put_role_policy(RoleName=f"{name}-fn", PolicyName="write-own-logs",
                        PolicyDocument=_allow(["logs:CreateLogStream", "logs:PutLogEvents"],
                                              group_arn))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=exec_role,
                Code={"ZipFile": _archive(_SOURCE)}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_function(FunctionName=name),
                                   "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    granted_role = _role(ctx, iam, f"{name}-ok", "apigateway.amazonaws.com")
    iam.put_role_policy(RoleName=f"{name}-ok", PolicyName="invoke-fn",
                        PolicyDocument=_allow("lambda:InvokeFunction", fn_arn))
    bare_role = _role(ctx, iam, f"{name}-no", "apigateway.amazonaws.com")

    api_id = ag.create_rest_api(name=name, description="sim2real integration credentials",
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    for part, role_arn in (("granted", granted_role), ("refused", bare_role)):
        rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="POST",
                      authorizationType="AWS_IAM")
        ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="POST", type="AWS",
                           integrationHttpMethod="POST", uri=uri, credentials=role_arn)
        ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                               statusCode="200")
        ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                                    statusCode="200", selectionPattern="")
    ag.create_deployment(restApiId=api_id, stageName="live")
    base = ctx.api_url(api_id, "live")

    marker, (_s, _h, text) = _until_ok(ctx, f"{base}/granted", "the granted route")
    assert json.loads(text) == {"marker": marker}, f"granted route answered {text!r}"

    refused = uuid.uuid4().hex
    status, headers, text = _post(ctx, f"{base}/refused", refused)
    assert (status, text) == (500, '{"message": "Internal server error"}'), (
        f"a role without lambda:InvokeFunction should give 500 Internal server error, "
        f"got {status}: {text[:300]!r}"
    )
    assert headers.get("x-amzn-errortype") == "InternalServerErrorException", (
        f"x-amzn-ErrorType was {headers.get('x-amzn-errortype')!r}"
    )

    # The control is sent after the refused call; once it is logged, the refused one would be too.
    barrier, (_s, _h, text) = _until_ok(ctx, f"{base}/granted", "the granted route again")
    deadline = time.monotonic() + 120
    while not _logged(logs, group, barrier):
        assert time.monotonic() < deadline, "the control invocation never reached the log group"
        time.sleep(3)
    leaked = _logged(logs, group, refused)
    assert leaked == [], f"the refused request ran the function: {leaked!r}"

    iam.put_role_policy(RoleName=f"{name}-no", PolicyName="invoke-fn",
                        PolicyDocument=_allow("lambda:InvokeFunction", fn_arn))
    marker, (_s, _h, text) = _until_ok(ctx, f"{base}/refused", "the route once its role was granted")
    assert json.loads(text) == {"marker": marker}, (
        f"after the grant the same route should run the function, got {text!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
