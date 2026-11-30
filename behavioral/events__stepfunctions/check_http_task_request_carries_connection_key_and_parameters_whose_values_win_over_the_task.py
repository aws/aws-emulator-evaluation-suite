"""http-task-request-carries-connection-key-and-parameters-whose-values-win-over-the-task."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-task-request-carries-connection-key-and-parameters-whose-values-win-over-the-task"
GROUP = "http-task"
SERVICES = ["events", "stepfunctions"]

_KEY_HEADER = "x-api-key"
_STAGE = "live"
# Answers seen only until a new role (its trust, then its grant) or a new usage-plan key takes
# effect; the execution is retried on these alone, a bounded number of times.
_SETTLING = ("States.TaskFailed", "Events.ConnectionResource.AccessDenied",
             "States.Http.StatusCode.403")

# The stage answers with the headers and query values the HTTP Task sent, as one JSON object.
_REFLECT = (
    '{"key":"$util.escapeJavaScript($input.params().header.get(\'x-api-key\'))",'
    '"sharedHeader":"$util.escapeJavaScript($input.params().header.get(\'x-shared-h\'))",'
    '"taskHeader":"$util.escapeJavaScript($input.params().header.get(\'x-task-h\'))",'
    '"connHeader":"$util.escapeJavaScript($input.params().header.get(\'x-conn-h\'))",'
    '"sharedQuery":"$util.escapeJavaScript($input.params().querystring.get(\'shared_q\'))",'
    '"taskQuery":"$util.escapeJavaScript($input.params().querystring.get(\'task_q\'))",'
    '"connQuery":"$util.escapeJavaScript($input.params().querystring.get(\'conn_q\'))"}'
)


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, unbounded when no runner budget applies."""
    left = ctx.time_left()
    return float("inf") if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, cap_s: float = 120.0):
    """Poll ``read()`` until ``done`` holds, bounded by the check's remaining time."""
    deadline = time.monotonic() + max(5.0, min(cap_s, _time_left(ctx) - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(2)


def _keyed_stage(ctx, key_value: str) -> str:
    """A REST API stage whose POST /echo needs ``key_value`` and reflects the request back."""
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-httptask-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="echo")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="POST",
                     authorizationType="NONE", apiKeyRequired=True)
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="POST", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                              statusCode="200", responseModels={"application/json": "Empty"})
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                   statusCode="200",
                                   responseTemplates={"application/json": _REFLECT})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    key_id = apigw.create_api_key(name=ctx.unique_name("sim2real-xsvc-httptask-key-"),
                                  enabled=True, value=key_value,
                                  tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=key_id), "NotFoundException"))
    plan_id = apigw.create_usage_plan(name=ctx.unique_name("sim2real-xsvc-httptask-plan-"),
                                      apiStages=[{"apiId": api_id, "stage": _STAGE}],
                                      tags={"sim2real": CHECK})["id"]

    def _drop_plan():
        apigw.update_usage_plan(usagePlanId=plan_id, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}])
        apigw.delete_usage_plan(usagePlanId=plan_id)

    ctx.on_cleanup(_teardown(_drop_plan, "NotFoundException"))
    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")

    return ctx.api_url(api_id, _STAGE) + "/echo"


def _http_role(ctx, conn_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-httptask-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:InvokeHTTPEndpoint", "Resource": "*"},
        {"Effect": "Allow", "Action": "events:RetrieveConnectionCredentials",
         "Resource": conn_arn},
        {"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue",
                                       "secretsmanager:DescribeSecret"],
         "Resource": f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:events!connection/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="http-task", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="http-task"),
                             "NoSuchEntity"))
    return arn


def _express_machine(ctx, role_arn: str, definition: dict) -> str:
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-xsvc-httptask-sm-")
    deadline = time.monotonic() + max(10.0, min(90.0, _time_left(ctx) - 120.0))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, type="EXPRESS",
                definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by the service yet.
            if (exc.response["Error"]["Code"] != "AccessDeniedException"
                    or attempt == 9 or time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return arn


def _run_sync(ctx, sm_arn: str) -> dict:
    """StartSyncExecution, retried only while the new role's grant or the stage's new key is not
    yet in effect."""
    sfn = ctx.client("stepfunctions")
    deadline = time.monotonic() + max(10.0, min(180.0, _time_left(ctx) - 90.0))
    for attempt in range(10):
        out = sfn.start_sync_execution(stateMachineArn=sm_arn, input="{}")
        if out["status"] == "SUCCEEDED" or attempt == 9 or time.monotonic() > deadline:
            return out
        if out.get("error") not in _SETTLING:
            return out
        time.sleep(min(2 ** attempt, 10))
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An HTTP Task's request carries its connection's API key, and the connection's header and
    query values join the task's own, the connection's winning where both name the same key.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/call-https-apis.html
    """
    events = ctx.client("events")
    key_value = secrets.token_hex(20)
    conn_shared_h, task_shared_h = secrets.token_hex(6), secrets.token_hex(6)
    conn_shared_q, task_shared_q = secrets.token_hex(6), secrets.token_hex(6)
    conn_only_h, task_only_h = secrets.token_hex(6), secrets.token_hex(6)
    conn_only_q, task_only_q = secrets.token_hex(6), secrets.token_hex(6)

    url = _keyed_stage(ctx, key_value)

    conn_name = ctx.unique_name("sim2real-xsvc-httptask-conn-")
    conn_arn = events.create_connection(
        Name=conn_name, AuthorizationType="API_KEY",
        AuthParameters={
            "ApiKeyAuthParameters": {"ApiKeyName": _KEY_HEADER, "ApiKeyValue": key_value},
            "InvocationHttpParameters": {
                "HeaderParameters": [
                    {"Key": "x-shared-h", "Value": conn_shared_h, "IsValueSecret": False},
                    {"Key": "x-conn-h", "Value": conn_only_h, "IsValueSecret": False}],
                "QueryStringParameters": [
                    {"Key": "shared_q", "Value": conn_shared_q, "IsValueSecret": False},
                    {"Key": "conn_q", "Value": conn_only_q, "IsValueSecret": False}],
            },
        },
    )["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_connection(Name=conn_name),
                             "ResourceNotFoundException"))
    state = _wait(ctx, lambda: events.describe_connection(Name=conn_name)["ConnectionState"],
                  lambda s: s in ("AUTHORIZED", "DEAUTHORIZED"), "connection state")
    assert state == "AUTHORIZED", f"API key connection settled at {state!r}, expected AUTHORIZED"

    role_arn = _http_role(ctx, conn_arn)
    definition = {"StartAt": "Call", "States": {"Call": {
        "Type": "Task", "Resource": "arn:aws:states:::http:invoke", "End": True,
        "Parameters": {
            "ApiEndpoint": url, "Method": "POST",
            "Authentication": {"ConnectionArn": conn_arn},
            "Headers": {"x-shared-h": task_shared_h, "x-task-h": task_only_h},
            "QueryParameters": {"shared_q": task_shared_q, "task_q": task_only_q},
            "RequestBody": {"probe": "merge"},
        },
    }}}
    sm_arn = _express_machine(ctx, role_arn, definition)

    out = _run_sync(ctx, sm_arn)
    assert out["status"] == "SUCCEEDED", (
        f"execution ended {out['status']!r} with error {out.get('error')!r}, expected SUCCEEDED"
    )
    result = json.loads(out["output"])
    assert result.get("StatusCode") == 200, f"HTTP Task StatusCode was {result.get('StatusCode')!r}"
    seen = result.get("ResponseBody")
    assert isinstance(seen, dict), f"ResponseBody was not parsed into an object: {seen!r}"

    want = {
        "key": key_value,
        "sharedHeader": conn_shared_h,
        "taskHeader": task_only_h,
        "connHeader": conn_only_h,
        "sharedQuery": conn_shared_q,
        "taskQuery": task_only_q,
        "connQuery": conn_only_q,
    }
    wrong = {k: (seen.get(k), v) for k, v in want.items() if seen.get(k) != v}
    named = {conn_shared_h: "connection", task_shared_h: "task", conn_shared_q: "connection",
             task_shared_q: "task", key_value: "connection key"}
    assert not wrong, (
        "the endpoint saw (got, expected) "
        + ", ".join(f"{k}: {named.get(g, 'absent' if not g else 'other')} value instead of "
                    f"{named.get(w, 'the expected')} value" for k, (g, w) in wrong.items())
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
