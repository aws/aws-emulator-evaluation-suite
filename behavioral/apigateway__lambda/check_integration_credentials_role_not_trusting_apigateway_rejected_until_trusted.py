"""integration-credentials-role-not-trusting-apigateway-rejected-until-trusted."""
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
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integration-credentials-role-not-trusting-apigateway-rejected-until-trusted"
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


def _post(ctx, url: str, body: bytes, content_type: str) -> tuple[int, dict, str]:
    """A SigV4-signed POST to the stage; ``(status, lower-cased headers, text)``."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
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


def _post_until_served(ctx, url: str, body: bytes, content_type: str) -> dict:
    """POST until the new stage and the function grant answer 200; raises on the bound."""
    last = None
    for attempt in range(10):
        try:
            status, _, text = _post(ctx, url, body, content_type)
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


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _integration_role(ctx, iam, trusted_service: str, fn_arn: str) -> tuple[str, str]:
    """A role allowed to invoke only ``fn_arn``, trusting ``trusted_service``."""
    role = ctx.unique_name("sim2real-xsvc-introle-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_trust(trusted_service),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="invoke", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="invoke"),
                             "NoSuchEntity"))
    return role, arn


def _route(apigw, api_id: str, root: str, part: str, uri: str, role_arn: str) -> None:
    """POST /<part>: an AWS (non-proxy) Lambda integration calling through ``role_arn``."""
    res = _gateway(apigw, apigw.create_resource, restApiId=api_id, parentId=root,
                   pathPart=part)["id"]
    _gateway(apigw, apigw.put_method, restApiId=api_id, resourceId=res, httpMethod="POST",
             authorizationType="AWS_IAM")
    _gateway(apigw, apigw.put_integration, restApiId=api_id, resourceId=res, httpMethod="POST",
             type="AWS", integrationHttpMethod="POST", uri=uri, credentials=role_arn)
    _gateway(apigw, apigw.put_method_response, restApiId=api_id, resourceId=res,
             httpMethod="POST", statusCode="200")
    _gateway(apigw, apigw.put_integration_response, restApiId=api_id, resourceId=res,
             httpMethod="POST", statusCode="200", selectionPattern="")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An AWS Lambda integration whose credentials role does not trust apigateway.amazonaws.com
    answers 500 without invoking the function, beside a trusted twin that is served; once the
    role trusts API Gateway the same call reaches the function.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/permissions.html
    """
    apigw, lam = ctx.client("apigateway"), ctx.client("lambda")
    iam, logs = ctx.client("iam"), ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-credfn-")
    group = f"/aws/lambda/{name}"
    fn_arn = _make_function(ctx, iam, lam, logs, name)
    partition = fn_arn.split(":")[1]
    _, trusted_arn = _integration_role(ctx, iam, "apigateway.amazonaws.com", fn_arn)
    untrusted, untrusted_arn = _integration_role(ctx, iam, "lambda.amazonaws.com", fn_arn)

    api_id = _gateway(apigw, apigw.create_rest_api, name=name,
                      endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG)["id"]
    ctx.on_cleanup(_teardown(lambda: _gateway(apigw, apigw.delete_rest_api, restApiId=api_id),
                             "NotFoundException"))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
           f"{fn_arn}/invocations")
    _route(apigw, api_id, root, "trusted", uri, trusted_arn)
    _route(apigw, api_id, root, "untrusted", uri, untrusted_arn)
    stored = {i["pathPart"]: apigw.get_integration(restApiId=api_id, resourceId=i["id"],
                                                   httpMethod="POST")["credentials"]
              for i in apigw.get_resources(restApiId=api_id)["items"] if i.get("pathPart")}
    assert stored == {"trusted": trusted_arn, "untrusted": untrusted_arn}, (
        f"the integrations read back credentials {stored!r}")
    _gateway(apigw, apigw.create_deployment, restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    served = _post_until_served(ctx, f"{base}/trusted", b'{"tag": "warm"}', "application/json")
    assert served == {"seen": "warm", "via": name}, f"the trusted route answered {served!r}"

    refused_tag = ctx.unique_name("refused-")
    status, headers, text = _post(ctx, f"{base}/untrusted",
                                  json.dumps({"tag": refused_tag}).encode(), "application/json")
    assert (status, text) == (500, '{"message": "Internal server error"}'), (
        f"the untrusted role's route was answered {status} {text[:300]!r}")
    assert headers.get("x-amzn-errortype") == "InternalServerErrorException", (
        f"the refusal's error type was {headers.get('x-amzn-errortype')!r}")

    control_tag = ctx.unique_name("control-")
    answer = _post_until_served(ctx, f"{base}/trusted",
                                json.dumps({"tag": control_tag}).encode(), "application/json")
    assert answer == {"seen": control_tag, "via": name}, f"the trusted control answered {answer!r}"
    latency, _ = _latency(lambda: _delivered(logs, group, control_tag))
    seen = _absent_for(lambda: _delivered(logs, group, refused_tag), latency)
    assert seen == [], f"the function ran for the refused call: {seen!r}"
    # A second observable independent of log delivery: every run tags the function itself.
    marks = _marked(lam, fn_arn, control_tag)
    assert refused_tag not in marks, "a run tagged the function for the refused call"

    iam.update_assume_role_policy(RoleName=untrusted, PolicyDocument=_trust(
        "apigateway.amazonaws.com"))
    restored_tag = ctx.unique_name("restored-")
    restored = _post_until_served(ctx, f"{base}/untrusted",
                                  json.dumps({"tag": restored_tag}).encode(), "application/json")
    assert restored == {"seen": restored_tag, "via": name}, (
        f"the re-trusted role's route answered {restored!r}")
    _latency(lambda: _delivered(logs, group, restored_tag))
    _marked(lam, fn_arn, restored_tag)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
