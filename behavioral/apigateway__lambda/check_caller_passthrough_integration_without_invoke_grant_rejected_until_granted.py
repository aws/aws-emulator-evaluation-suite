"""caller-passthrough-integration-without-invoke-grant-rejected-until-granted."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile
from urllib.parse import urlsplit

from botocore.auth import SigV4Auth
from botocore.credentials import ReadOnlyCredentials
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "caller-passthrough-integration-without-invoke-grant-rejected-until-granted"
GROUP = "integration-credentials"
SERVICES = ["apigateway", "lambda"]

_STAGE = "live"
_TAG = {"sim2real": CHECK}

_SOURCE = '''
import boto3

_LAMBDA = boto3.client("lambda")


def handler(event, context):
    mark = event.get("tag")
    if mark:
        own = ":".join(context.invoked_function_arn.split(":")[:7])
        _LAMBDA.tag_resource(Resource=own, Tags={mark: "ran"})
    print("invoked " + str(mark))
    return {"seen": event.get("tag"), "via": context.function_name}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 10, interval_s: float = 2.0,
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, creds, url: str, body: bytes, content_type: str) -> tuple[int, dict, str]:
    """A POST signed with ``creds``; ``(status, lower-cased headers, text)``."""
    headers = {"Host": urlsplit(url).netloc, "Content-Type": content_type}
    req = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    http_req = urllib.request.Request(url, data=body, headers=dict(req.headers.items()),
                                      method="POST")
    try:
        with urllib.request.urlopen(http_req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode()


def _post_until_served(ctx, creds, url: str, body: bytes, content_type: str) -> dict:
    """POST until the stage and the caller's grants answer 200; raises on the bound."""
    last = None
    for attempt in range(10):
        try:
            status, _, text = _post(ctx, creds, url, body, content_type)
        except urllib.error.URLError as exc:
            status, text = None, repr(exc)
        if status == 200:
            return json.loads(text)
        last = (status, text[:300])
        time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"POST {urlsplit(url).path} never answered 200; last {last!r}")


def _gateway(apigw, fn, *args, **kwargs):
    """An API Gateway control call, retried only on its per-account mutation throttle."""
    for attempt in range(6):
        try:
            return fn(*args, **kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(min(2 ** (attempt + 1), 30))
    raise AssertionError("unreachable")


def _delete_function(lam, name: str) -> None:
    lam.delete_function(FunctionName=name)


def _make_function(ctx, iam, lam, logs, name: str) -> str:
    role = ctx.unique_name("sim2real-xsvc-valrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    log_arn = f"arn:{role_arn.split(':')[1]}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{name}*"
    iam.put_role_policy(RoleName=role, PolicyName="logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": log_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="logs"),
                             "NoSuchEntity"))
    fn_own = f"arn:{role_arn.split(':')[1]}:lambda:{ctx.region}:{ctx.account}:function:{name}"
    iam.put_role_policy(RoleName=role, PolicyName="mark", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "lambda:TagResource", "Resource": fn_own}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="mark"),
                             "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zip(_SOURCE)}, Timeout=10, Tags=_TAG)["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created execution role is not yet assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_teardown(lambda: _delete_function(lam, name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn_arn


def _delivered(logs, group: str, tag: str) -> list:
    """Log lines in which the function recorded an invocation carrying ``tag``."""
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{tag}"')
        events = [e for page in pages for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [e["message"] for e in events if "invoked " in e["message"]]


def _marked(lam, fn_arn: str, tag: str, *, budget_s: float = 30.0) -> dict:
    """The function's tags once the run carrying ``tag`` has tagged it; raises on the bound."""
    deadline = time.monotonic() + budget_s
    while True:
        marks = lam.list_tags(Resource=fn_arn)["Tags"]
        if tag in marks:
            return marks
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no run marked the function within {budget_s}s; keys {sorted(marks)!r}")
        time.sleep(2)


def _latency(observe, *, budget_s: float = 120.0, poll_s: float = 1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the control invocation was not logged within {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 2.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _passthrough(partition: str) -> str:
    """The credentials value that makes the integration call as the request's signer."""
    return f"arn:{partition}:iam::*:user/*"


def _caller(ctx, iam, partition: str, api_id: str, fn_arn: str | None) -> tuple[str, str]:
    """A role this account may assume, allowed to call the API's POST methods, and
    ``lambda:InvokeFunction`` on ``fn_arn`` when one is given."""
    role = ctx.unique_name("sim2real-xsvc-caller-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _grant(ctx, iam, role, partition, api_id, fn_arn)
    return role, arn


def _grant(ctx, iam, role: str, partition: str, api_id: str, fn_arn: str | None) -> None:
    statements = [{"Effect": "Allow", "Action": "execute-api:Invoke",
                   "Resource": f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/POST/*"}]
    if fn_arn:
        statements.append({"Effect": "Allow", "Action": "lambda:InvokeFunction",
                           "Resource": fn_arn})
    iam.put_role_policy(RoleName=role, PolicyName="call", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="call"),
                             "NoSuchEntity"))


def _session(ctx, role_arn: str) -> ReadOnlyCredentials:
    """Credentials of a fresh session of ``role_arn``, retried while its trust propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="caller")["Credentials"]
            return ReadOnlyCredentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _post_past_denial(ctx, creds, url: str, body: bytes) -> tuple[int, dict, str]:
    """POST, waiting out the 403 a new role's execute-api grant answers while it propagates."""
    for attempt in range(10):
        status, headers, text = _post(ctx, creds, url, body, "application/json")
        if status != 403 or attempt == 9:
            return status, headers, text
        time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An AWS Lambda integration whose credentials pass the caller's identity through invokes the
    function only for a caller IAM allows lambda:InvokeFunction: a caller allowed only to call the
    API is refused without a run until that grant is added.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegration.html
    """
    apigw, lam = ctx.client("apigateway"), ctx.client("lambda")
    iam, logs = ctx.client("iam"), ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-passfn-")
    group = f"/aws/lambda/{name}"
    fn_arn = _make_function(ctx, iam, lam, logs, name)
    partition = fn_arn.split(":")[1]
    passthrough = _passthrough(partition)

    api_id = _gateway(apigw, apigw.create_rest_api, name=name,
                      endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG)["id"]
    ctx.on_cleanup(_teardown(lambda: _gateway(apigw, apigw.delete_rest_api, restApiId=api_id),
                             "NotFoundException"))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    res = _gateway(apigw, apigw.create_resource, restApiId=api_id, parentId=root,
                   pathPart="run")["id"]
    _gateway(apigw, apigw.put_method, restApiId=api_id, resourceId=res, httpMethod="POST",
             authorizationType="AWS_IAM")
    uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
           f"{fn_arn}/invocations")
    _gateway(apigw, apigw.put_integration, restApiId=api_id, resourceId=res, httpMethod="POST",
             type="AWS", integrationHttpMethod="POST", uri=uri, credentials=passthrough)
    _gateway(apigw, apigw.put_method_response, restApiId=api_id, resourceId=res,
             httpMethod="POST", statusCode="200")
    _gateway(apigw, apigw.put_integration_response, restApiId=api_id, resourceId=res,
             httpMethod="POST", statusCode="200", selectionPattern="")
    stored = apigw.get_integration(restApiId=api_id, resourceId=res, httpMethod="POST")
    assert stored["credentials"] == passthrough, (
        f"the integration's credentials read back as {stored.get('credentials')!r}")
    _gateway(apigw, apigw.create_deployment, restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/run"

    _, granted_arn = _caller(ctx, iam, partition, api_id, fn_arn)
    narrow, narrow_arn = _caller(ctx, iam, partition, api_id, None)
    granted, limited = _session(ctx, granted_arn), _session(ctx, narrow_arn)

    served = _post_until_served(ctx, granted, url, b'{"tag": "warm"}', "application/json")
    assert served == {"seen": "warm", "via": name}, f"the granted caller was answered {served!r}"

    refused_tag = ctx.unique_name("refused-")
    status, headers, text = _post_past_denial(ctx, limited, url,
                                              json.dumps({"tag": refused_tag}).encode())
    assert (status, text) == (500, '{"message": "Internal server error"}'), (
        f"the caller without lambda:InvokeFunction was answered {status} {text[:300]!r}")
    assert headers.get("x-amzn-errortype") == "InternalServerErrorException", (
        f"the refusal's error type was {headers.get('x-amzn-errortype')!r}")

    control_tag = ctx.unique_name("control-")
    answer = _post_until_served(ctx, granted, url, json.dumps({"tag": control_tag}).encode(),
                                "application/json")
    assert answer == {"seen": control_tag, "via": name}, f"the granted control answered {answer!r}"
    latency, _ = _latency(lambda: _delivered(logs, group, control_tag))
    seen = _absent_for(lambda: _delivered(logs, group, refused_tag), latency)
    assert seen == [], f"the function ran for the refused caller: {seen!r}"
    # A second observable independent of log delivery: every run tags the function itself.
    marks = _marked(lam, fn_arn, control_tag)
    assert refused_tag not in marks, "a run tagged the function for the refused caller"

    _grant(ctx, iam, narrow, partition, api_id, fn_arn)
    restored_tag = ctx.unique_name("restored-")
    restored = _post_until_served(ctx, limited, url, json.dumps({"tag": restored_tag}).encode(),
                                  "application/json")
    assert restored == {"seen": restored_tag, "via": name}, (
        f"the newly granted caller was answered {restored!r}")
    _latency(lambda: _delivered(logs, group, restored_tag))
    _marked(lam, fn_arn, restored_tag)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
