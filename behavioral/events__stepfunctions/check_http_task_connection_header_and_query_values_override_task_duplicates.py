"""http-task-connection-header-and-query-values-override-task-duplicates."""
from __future__ import annotations

import io
import json
import secrets
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-task-connection-header-and-query-values-override-task-duplicates"
GROUP = "http-task-connection-merge"
SERVICES = ["events", "stepfunctions"]

_BUDGET_S = 600.0
_STAGE = "live"

# The echo answers with what API Gateway handed it; the API key is reported only as a match.
_ECHO_SOURCE = """
import hmac
import json
import os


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


def _echo_function(ctx, key_value):
    """A function with no permissions of its own that answers each request with what it saw."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _service_role(ctx, "lambda.amazonaws.com", None)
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
                Environment={"Variables": {"ISSUED_KEY": key_value}},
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


def _http_task_role(ctx, conn_name, conn_arn, machine_name):
    partition = conn_arn.split(":")[1]
    return _service_role(ctx, "states.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:InvokeHTTPEndpoint",
         "Resource": f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"},
        {"Effect": "Allow", "Action": "events:RetrieveConnectionCredentials", "Resource": conn_arn},
        {"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue",
                                       "secretsmanager:DescribeSecret"],
         "Resource": f"arn:{partition}:secretsmanager:{ctx.region}:{ctx.account}:secret:"
                     f"events!connection/{conn_name}/*"},
    ]})


def _state_machine(ctx, name, role_arn, definition):
    sfn = ctx.client("stepfunctions")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions refuses a role whose trust policy has not propagated yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.5 ** attempt, 15.0))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return arn


def _run(ctx, machine_arn):
    """Run once to its end; re-run only while Step Functions cannot yet assume the new role."""
    sfn = ctx.client("stepfunctions")
    for attempt in range(8):
        exec_arn = sfn.start_execution(stateMachineArn=machine_arn, input="{}")["executionArn"]
        desc = _poll(lambda a=exec_arn: sfn.describe_execution(executionArn=a),
                     lambda d: d["status"] != "RUNNING", budget_s=_wait_s(ctx, _BUDGET_S / 2),
                     what="execution finished")
        if "is not authorized to assume" not in (desc.get("cause") or "") or attempt == 7:
            return desc
        time.sleep(min(3.0 * 1.5 ** attempt, 20.0))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A header or query key set on both the connection and the HTTP Task reaches the API once,
    with the connection's value; keys set on only one side reach it too.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/call-https-apis.html
    """
    key_value = secrets.token_hex(24)
    fn_name, fn_arn = _echo_function(ctx, key_value)
    url = _keyed_api(ctx, fn_name, fn_arn, key_value)

    conn_header, task_header = f"conn-{uuid.uuid4().hex[:12]}", f"task-{uuid.uuid4().hex[:12]}"
    conn_query, task_query = f"conn-{uuid.uuid4().hex[:12]}", f"task-{uuid.uuid4().hex[:12]}"
    conn_only, task_only = uuid.uuid4().hex, uuid.uuid4().hex
    conn_name, conn_arn = _connection(ctx, key_value, {
        "HeaderParameters": [
            {"Key": "x-tier", "Value": conn_header, "IsValueSecret": False},
            {"Key": "x-conn-only", "Value": conn_only, "IsValueSecret": False},
        ],
        "QueryStringParameters": [
            {"Key": "tier", "Value": conn_query, "IsValueSecret": False},
            {"Key": "conn_only", "Value": conn_only, "IsValueSecret": False},
        ],
    })

    machine_name = ctx.unique_name("sim2real-xsvc-sm-")
    role_arn = _http_task_role(ctx, conn_name, conn_arn, machine_name)
    machine_arn = _state_machine(ctx, machine_name, role_arn, {
        "StartAt": "Call",
        "States": {"Call": {
            "Type": "Task", "Resource": "arn:aws:states:::http:invoke",
            "Parameters": {
                "ApiEndpoint": url, "Method": "POST",
                "Authentication": {"ConnectionArn": conn_arn},
                "Headers": {"x-tier": task_header, "x-task-only": task_only},
                "QueryParameters": {"tier": task_query, "task_only": task_only},
                "RequestBody": {"ping": task_only},
            },
            # A new usage plan key and a new role policy take a moment to apply.
            "Retry": [{"ErrorEquals": ["States.Http.StatusCode.403",
                                       "Events.ConnectionResource.AccessDenied"],
                       "IntervalSeconds": 2, "MaxAttempts": 10, "BackoffRate": 1.5}],
            "End": True,
        }},
    })

    desc = _run(ctx, machine_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"the HTTP Task should reach the keyed stage; status {desc['status']!r}, "
        f"error {desc.get('error')!r}, cause {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert out["StatusCode"] == 200, f"the stage answered {out['StatusCode']!r}, expected 200"
    seen = out["ResponseBody"]
    assert isinstance(seen, dict), f"a JSON answer should arrive parsed, got {seen!r}"
    assert seen["keyMatches"] == [True], (
        f"the API should receive the connection's API key once as x-api-key; "
        f"per presented value it matched {seen['keyMatches']!r}"
    )
    hdrs = seen["headers"]
    assert hdrs.get("x-tier") == [conn_header], (
        f"x-tier should arrive once with the connection's value {conn_header!r} (the task set "
        f"{task_header!r}); the API saw {hdrs.get('x-tier')!r}"
    )
    assert hdrs.get("x-conn-only") == [conn_only], (
        f"a header only the connection sets should arrive; saw {hdrs.get('x-conn-only')!r}"
    )
    assert hdrs.get("x-task-only") == [task_only], (
        f"a header only the task sets should arrive; saw {hdrs.get('x-task-only')!r}"
    )
    query = seen["query"]
    assert query.get("tier") == [conn_query], (
        f"query key tier should arrive once with the connection's value {conn_query!r} (the task "
        f"set {task_query!r}); the API saw {query.get('tier')!r}"
    )
    assert query.get("conn_only") == [conn_only], (
        f"a query key only the connection sets should arrive; saw {query.get('conn_only')!r}"
    )
    assert query.get("task_only") == [task_only], (
        f"a query key only the task sets should arrive; saw {query.get('task_only')!r}"
    )
    assert seen["method"] == "POST", f"the API saw method {seen['method']!r}, expected POST"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
