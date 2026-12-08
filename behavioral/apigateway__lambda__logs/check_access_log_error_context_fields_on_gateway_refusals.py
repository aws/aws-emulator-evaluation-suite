"""access-log-error-context-fields-on-gateway-refusals."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-log-error-context-fields-on-gateway-refusals"
GROUP = "access-logging"
SERVICES = ["apigateway", "lambda", "logs"]

_STAGE = "logged"
_FORMAT = json.dumps({
    "rid": "$context.requestId",
    "resource": "$context.resourcePath",
    "status": "$context.status",
    "type": "$context.error.responseType",
    "message": "$context.error.message",
    "authorizerError": "$context.authorizer.error",
    "integrationLatency": "$context.integrationLatency",
    "length": "$context.responseLength",
    "waf": "$context.wafResponseCode",
}, separators=(",", ":"))

# A TOKEN authorizer call fails; a proxy call returns a body that is not a string.
_HANDLER = r'''
def handler(event, context):
    if event.get("type") == "TOKEN":
        raise RuntimeError("authorizer refuses to decide")
    return {"statusCode": 200, "body": {"not": "a string"}}
'''


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _with_backoff(fn, attempts: int = 8):
    """Call ``fn``, waiting out only the control plane's per-account rate limit."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(8.0, 1.0 * 2**attempt))
    raise AssertionError("unreachable")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("paths.py", source)
    return buf.getvalue()


def _role(ctx, iam, service: str, statements: list[dict] | None) -> str:
    name = ctx.unique_name("sim2real-behav-alog-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                                 "NoSuchEntity"))
    return arn


def _function(ctx, lam, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-behav-alog-")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    for attempt in range(10):  # a new role is not assumable by Lambda at once
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="paths.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _account_role(ctx, ag, role_arn: str) -> None:
    """Point the account's CloudWatch role at ``role_arn``, restoring the previous value after."""
    before = ag.get_account().get("cloudwatchRoleArn") or ""

    def restore() -> None:
        _with_backoff(lambda: ag.update_account(patchOperations=[
            {"op": "replace", "path": "/cloudwatchRoleArn", "value": before}]))

    ctx.on_cleanup(restore)
    for attempt in range(10):  # API Gateway checks it can assume the new role
        try:
            _with_backoff(lambda: ag.update_account(patchOperations=[
                {"op": "replace", "path": "/cloudwatchRoleArn", "value": role_arn}]))
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 10))


def _line(logs, group: str, rid: str, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        pages = logs.get_paginator("filter_log_events").paginate(logGroupName=group)
        for page in pages:
            for event in page["events"]:
                doc = json.loads(event["message"])
                if doc.get("rid") == rid:
                    return doc
        if time.monotonic() > deadline:
            streams = logs.describe_log_streams(logGroupName=group)["logStreams"]
            raise AssertionError(
                f"no access log line for request {rid} in {budget_s}s; the group holds "
                f"{len(streams)} stream(s)")
        time.sleep(2.0)


def _logged_lines(logs, group: str) -> dict[str, dict]:
    lines = {}
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        for event in page["events"]:
            doc = json.loads(event["message"])
            lines[doc.get("rid")] = doc
    return lines


def _until_logging(logs, group: str, url: str, verify, budget_s: float = 420.0) -> None:
    """Repeat a served request until one of them is logged; the first ones after the
    access log is configured are not."""
    deadline = time.monotonic() + budget_s
    sent: list[str] = []
    while True:
        try:
            resp = requests.get(url, timeout=20, verify=verify)
            if resp.status_code == 200:
                sent.append(resp.headers["x-amzn-RequestId"])
        except requests.ConnectionError:  # a new stage host can take a moment to resolve
            pass
        if set(sent) & set(_logged_lines(logs, group)):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"none of {len(sent)} served requests was logged in {budget_s}s")
        # poll-interval: each pass sends one more served request; a faster pace only adds load
        time.sleep(5.0)


def _get(url: str, verify, headers: dict | None = None):
    resp = requests.get(url, headers=headers or {}, timeout=20, verify=verify)
    return resp.status_code, resp.headers, resp.text


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:metrics",
      "concern:negative-classes", "dp:endpoint", "plane:data",
      "resource:account-singleton:apigateway-account")
def run(ctx) -> None:
    """Each gateway refusal (missing route 403, throttled 429, failing authorizer 500, malformed
    proxy reply 502) writes an access log line whose responseType, error and latency fields name it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ag = ctx.client("apigateway")

    push_role = _role(ctx, iam, "apigateway.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:DescribeLogGroups",
                   "logs:DescribeLogStreams", "logs:PutLogEvents", "logs:GetLogEvents",
                   "logs:FilterLogEvents"],
        "Resource": "*",
    }])
    _account_role(ctx, ag, push_role)
    group = ctx.unique_name("sim2real-behav-alog-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    fn = _function(ctx, lam, _role(ctx, iam, "lambda.amazonaws.com", None))
    fn_arn = lam.get_function_configuration(FunctionName=fn)["FunctionArn"]
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"

    api_id = _with_backoff(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-alog-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_teardown(lambda: _with_backoff(lambda: ag.delete_rest_api(restApiId=api_id)),
                             "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    authorizer = ag.create_authorizer(
        restApiId=api_id, name="failing", type="TOKEN", authorizerUri=uri,
        identitySource="method.request.header.Authorization", authorizerResultTtlInSeconds=0,
    )["id"]
    lam.add_permission(
        FunctionName=fn, StatementId="stage", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*",
    )
    for part, auth, integration in (
        ("open", {}, {"type": "MOCK", "requestTemplates": {"application/json": '{"statusCode": 200}'}}),
        ("limited", {}, {"type": "MOCK", "requestTemplates": {"application/json": '{"statusCode": 200}'}}),
        ("guarded", {"authorizationType": "CUSTOM", "authorizerId": authorizer},
         {"type": "MOCK", "requestTemplates": {"application/json": '{"statusCode": 200}'}}),
        ("broken", {}, {"type": "AWS_PROXY", "integrationHttpMethod": "POST", "uri": uri}),
    ):
        res = _with_backoff(lambda p=part: ag.create_resource(
            restApiId=api_id, parentId=root, pathPart=p))["id"]
        common = {"restApiId": api_id, "resourceId": res, "httpMethod": "GET"}
        _with_backoff(lambda c=common, a=auth: ag.put_method(
            **c, **(a or {"authorizationType": "NONE"})))
        _with_backoff(lambda c=common, i=integration: ag.put_integration(**c, **i))
        if integration["type"] == "MOCK":
            _with_backoff(lambda c=common: ag.put_method_response(statusCode="200", **c))
            _with_backoff(lambda c=common: ag.put_integration_response(
                statusCode="200", selectionPattern="",
                responseTemplates={"application/json": '{"served": true}'}, **c))
    deployment = _with_backoff(lambda: ag.create_deployment(restApiId=api_id))["id"]
    _with_backoff(lambda: ag.create_stage(
        restApiId=api_id, stageName=_STAGE, deploymentId=deployment,
        tags={"sim2real": CHECK},
    ))
    _with_backoff(lambda: ag.update_stage(restApiId=api_id, stageName=_STAGE, patchOperations=[
        {"op": "replace", "path": "/accessLogSettings/destinationArn",
         "value": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"},
        {"op": "replace", "path": "/accessLogSettings/format", "value": _FORMAT},
        {"op": "replace", "path": "/limited/GET/throttling/rateLimit", "value": "0"},
        {"op": "replace", "path": "/limited/GET/throttling/burstLimit", "value": "0"},
    ]))
    base = ctx.rest_api_url(api_id, _STAGE)

    _until_logging(logs, group, f"{base}/open", ctx.http_verify)

    answers, lines = {}, {}
    for label, path, extra in (
        ("open", "/open", None),
        ("missing", "/nope", None),
        ("throttled", "/limited", None),
        ("authorizer", "/guarded", {"Authorization": "token"}),
        ("malformed", "/broken", None),
    ):
        status, headers, text = _get(f"{base}{path}", ctx.http_verify, extra)
        answers[label] = (status, headers.get("x-amzn-ErrorType"), text)
        lines[label] = _line(logs, group, headers["x-amzn-RequestId"])
    for label, doc in lines.items():
        doc.pop("rid")
        size = len(answers[label][2].encode())
        assert doc.pop("length") == str(size), (
            f"the {label} line's responseLength differs from the {size}-byte body: {doc!r}"
        )

    want_answers = {
        "open": (200, None, '{"served": true}'),
        "missing": (403, "MissingAuthenticationTokenException",
                    '{"message":"Missing Authentication Token"}'),
        "throttled": (429, "TooManyRequestsException", '{"message":"Too Many Requests"}'),
        "authorizer": (500, "AuthorizerConfigurationException", '{"message":null}'),
        "malformed": (502, "InternalServerErrorException", '{"message": "Internal server error"}'),
    }
    assert answers == want_answers, f"the stage answered {answers!r}"
    # An integration that ran reports its latency in milliseconds; a refusal before it reports "-".
    for label in ("open", "malformed"):
        latency = lines[label].pop("integrationLatency")
        assert latency.isdigit(), f"the {label} line's integrationLatency is {latency!r}"
    quiet = {"authorizerError": "-", "integrationLatency": "-", "waf": "-"}
    want_lines = {
        "open": {"resource": "/open", "status": "200", "type": "-", "message": "-",
                 "authorizerError": "-", "waf": "-"},
        # An unmatched request has no resource; the field carries the stage-prefixed path.
        "missing": {**quiet, "resource": f"/{_STAGE}/nope", "status": "403",
                    "type": "MISSING_AUTHENTICATION_TOKEN",
                    "message": "Missing Authentication Token"},
        "throttled": {**quiet, "resource": "/limited", "status": "429", "type": "THROTTLED",
                      "message": "Too Many Requests"},
        "authorizer": {**quiet, "resource": "/guarded", "status": "500",
                       "type": "AUTHORIZER_FAILURE", "message": "-",
                       "authorizerError": "Execution failed due to an authorizer error"},
        "malformed": {"resource": "/broken", "status": "502", "type": "DEFAULT_5XX",
                      "message": "Internal server error", "authorizerError": "-", "waf": "-"},
    }
    assert lines == want_lines, f"the access log lines read {lines!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
