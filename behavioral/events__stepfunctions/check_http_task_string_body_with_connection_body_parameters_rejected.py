"""http-task-string-body-with-connection-body-parameters-rejected."""
from __future__ import annotations

import io
import json
import secrets
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-task-string-body-with-connection-body-parameters-rejected"
GROUP = "http-task-connection-merge"
SERVICES = ["events", "stepfunctions"]

_BUDGET_S = 600.0
_STAGE = "live"

# The echo records each request it is handed on the queue, then answers with the same record.
_ECHO_SOURCE = """
import hmac
import json
import os

import boto3

_SQS = boto3.client("sqs")


def handler(event, context):
    multi = {}
    for name, values in (event.get("multiValueHeaders") or {}).items():
        multi[name.lower()] = values
    presented = multi.pop("x-api-key", [""])
    expected = os.environ["ISSUED_KEY"].encode()
    seen = {
        "method": event.get("httpMethod"),
        "headers": multi,
        "query": event.get("multiValueQueryStringParameters") or {},
        "body": event.get("body"),
        "keyMatches": [hmac.compare_digest(v.encode(), expected) for v in presented],
    }
    _SQS.send_message(QueueUrl=os.environ["RECORD_QUEUE"], MessageBody=json.dumps(seen))
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps(seen)}
"""


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _wait_s(ctx, cap):
    """A wait no longer than ``cap`` and no longer than the check has left, never below 5 s."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(5.0, min(cap, left - 45.0))


def _poll(read, done, *, budget_s, what):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _service_role(ctx, principal, policy):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _record_queue(ctx):
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-seen-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _drain(ctx, queue_url):
    """Every request record waiting on the queue, deleted as it is read."""
    sqs = ctx.client("sqs")
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    records = []
    for msg in got.get("Messages", []):
        records.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return records


def _echo_function(ctx, key_value, queue_url, queue_arn):
    """A function that may only write to the record queue; it records and answers each request."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _service_role(ctx, "lambda.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]})
    name = ctx.unique_name("sim2real-xsvc-echo-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("echo.py", _ECHO_SOURCE)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="echo.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
                Environment={"Variables": {"RECORD_QUEUE": queue_url, "ISSUED_KEY": key_value}},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.5 ** attempt, 15.0))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _poll(lambda: lam.get_function(FunctionName=name)["Configuration"]["State"],
          lambda s: s == "Active", budget_s=_wait_s(ctx, 120.0), what="function Active")
    return name, arn


def _keyed_api(ctx, fn_name, fn_arn, key_value):
    """A REST API stage whose one route requires API key ``key_value`` and proxies to the echo
    function. Returns the route URL.
    """
    apigw = ctx.client("apigateway")
    lam = ctx.client("lambda")
    partition = fn_arn.split(":")[1]
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-api-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_rest_api_teardown(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="inbox")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res_id, httpMethod="ANY",
                     authorizationType="NONE", apiKeyRequired=True)
    apigw.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="ANY", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
            f"{fn_arn}/invocations",
    )
    lam.add_permission(
        FunctionName=fn_name, StatementId="stage-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*/inbox",
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    key_id = apigw.create_api_key(name=ctx.unique_name("sim2real-xsvc-key-"), enabled=True,
                                  value=key_value, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=key_id), "NotFoundException"))
    plan_id = apigw.create_usage_plan(
        name=ctx.unique_name("sim2real-xsvc-plan-"),
        apiStages=[{"apiId": api_id, "stage": _STAGE}], tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_usage_plan_teardown(apigw, plan_id, api_id))
    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    return ctx.api_url(api_id, _STAGE) + "/inbox"


def _rest_api_teardown(apigw, api_id):
    def undo():
        # DeleteRestApi is rate limited per account; wait out a throttle a bounded number of times.
        for attempt in range(6):
            try:
                apigw.delete_rest_api(restApiId=api_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 5:
                    raise
                time.sleep(5.0 * (attempt + 1))

    return undo


def _usage_plan_teardown(apigw, plan_id, api_id):
    def undo():
        try:
            apigw.update_usage_plan(usagePlanId=plan_id, patchOperations=[
                {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}])
            apigw.delete_usage_plan(usagePlanId=plan_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _connection(ctx, key_value, http_parameters):
    events = ctx.client("events")
    name = ctx.unique_name("sim2real-xsvc-conn-")
    arn = events.create_connection(
        Name=name, AuthorizationType="API_KEY",
        AuthParameters={
            "ApiKeyAuthParameters": {"ApiKeyName": "x-api-key", "ApiKeyValue": key_value},
            "InvocationHttpParameters": http_parameters,
        },
    )["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_connection(Name=name),
                             "ResourceNotFoundException"))
    state = _poll(lambda: events.describe_connection(Name=name)["ConnectionState"],
                  lambda s: s not in ("CREATING", "AUTHORIZING"),
                  budget_s=_wait_s(ctx, 90.0), what="connection settled")
    assert state == "AUTHORIZED", f"an API key connection should settle AUTHORIZED, got {state!r}"
    return name, arn


def _latency(observe, *, budget_s):
    """``(seconds, result)`` until ``observe()`` first returns something non-empty."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the control request never reached the API in {budget_s:.0f}s")
        time.sleep(1.0)


def _absent_for(observe, latency_s, *, factor=3.0, floor_s=10.0):
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1.0)


def _test_role(ctx, conn_name, conn_arn):
    partition = conn_arn.split(":")[1]
    return _service_role(ctx, "states.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:InvokeHTTPEndpoint", "Resource": "*"},
        {"Effect": "Allow", "Action": "events:RetrieveConnectionCredentials", "Resource": conn_arn},
        {"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue",
                                       "secretsmanager:DescribeSecret"],
         "Resource": f"arn:{partition}:secretsmanager:{ctx.region}:{ctx.account}:secret:"
                     f"events!connection/{conn_name}/*"},
    ]})


def _test_state(ctx, state, role_arn, state_input):
    """TestState the HTTP Task; re-try only while a new role, policy or API key is settling."""
    sfn = ctx.client("stepfunctions")
    settling = ("States.Http.StatusCode.403", "Events.ConnectionResource.AccessDenied")
    for attempt in range(10):
        try:
            got = sfn.test_state(definition=json.dumps(state), roleArn=role_arn,
                                 input=json.dumps(state_input))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        else:
            if got.get("error") not in settling and "is not authorized to assume" not in (
                    got.get("cause") or ""):
                return got
            if attempt == 9:
                return got
        time.sleep(min(2.0 * 1.5 ** attempt, 20.0))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With connection body parameters set, a JSON-object RequestBody is merged (connection values
    win on a shared key) but a string RequestBody fails States.Runtime and never reaches the API.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/call-https-apis.html
    """
    queue_url, queue_arn = _record_queue(ctx)
    key_value = secrets.token_hex(24)
    fn_name, fn_arn = _echo_function(ctx, key_value, queue_url, queue_arn)
    url = _keyed_api(ctx, fn_name, fn_arn, key_value)
    conn_mode, conn_origin = uuid.uuid4().hex, uuid.uuid4().hex
    conn_name, conn_arn = _connection(ctx, key_value, {"BodyParameters": [
        {"Key": "mode", "Value": conn_mode, "IsValueSecret": False},
        {"Key": "origin", "Value": conn_origin, "IsValueSecret": False},
    ]})
    role_arn = _test_role(ctx, conn_name, conn_arn)
    state = {
        "Type": "Task", "Resource": "arn:aws:states:::http:invoke",
        "Parameters": {
            "ApiEndpoint": url, "Method": "POST",
            "Authentication": {"ConnectionArn": conn_arn},
            "Headers": {"content-type": "application/json"},
            "RequestBody.$": "$.body",
        },
        "End": True,
    }

    def arrived(nonce):
        return lambda: [r for r in _drain(ctx, queue_url) if nonce in (r.get("body") or "")]

    # Control: an object body, sharing the key "mode" with the connection.
    control_nonce = uuid.uuid4().hex
    got = _test_state(ctx, state, role_arn,
                      {"body": {"mode": "from-task", "order": {"ref": control_nonce, "qty": 2}}})
    assert got["status"] == "SUCCEEDED", (
        f"an object RequestBody should be sent; TestState answered {got['status']!r}, "
        f"error {got.get('error')!r}, cause {got.get('cause')!r}"
    )
    latency, records = _latency(arrived(control_nonce), budget_s=_wait_s(ctx, 60.0))
    sent = json.loads(records[0]["body"])
    assert sent == {"mode": conn_mode, "origin": conn_origin,
                    "order": {"ref": control_nonce, "qty": 2}}, (
        f"the API should receive the task body merged with the connection's body parameters, "
        f"the connection's mode winning; it received {sent!r}"
    )
    assert records[0]["keyMatches"] == [True], (
        f"the API should receive the connection's API key once; matches {records[0]['keyMatches']!r}"
    )

    # The one broken thing: the same state handed a string body.
    refused_nonce = uuid.uuid4().hex
    got = _test_state(ctx, state, role_arn, {"body": f"ref={refused_nonce}"})
    assert (got["status"], got.get("error"), got.get("cause")) == (
        "FAILED", "States.Runtime",
        "Cannot merge connection body authorization parameters with request body.",
    ), (
        f"a string RequestBody beside connection body parameters should fail States.Runtime; "
        f"TestState answered {got['status']!r}, error {got.get('error')!r}, "
        f"cause {got.get('cause')!r}"
    )
    leaked = _absent_for(arrived(refused_nonce), latency)
    assert leaked == [], f"the refused request reached the API anyway: {leaked!r}"

    # The same nonce in an object body is sent, so only the string form was refused.
    got = _test_state(ctx, state, role_arn, {"body": {"ref": refused_nonce}})
    assert got["status"] == "SUCCEEDED", (
        f"the object form of the refused body should be sent; got {got['status']!r}, "
        f"error {got.get('error')!r}"
    )
    _, records = _latency(arrived(refused_nonce), budget_s=_wait_s(ctx, 60.0))
    sent = json.loads(records[0]["body"])
    assert sent == {"ref": refused_nonce, "mode": conn_mode, "origin": conn_origin}, (
        f"the restored body should arrive merged; the API received {sent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
