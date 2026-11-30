"""http-task-without-a-connection-reference-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-task-without-a-connection-reference-rejected"
GROUP = "http-task"
SERVICES = ["events", "stepfunctions"]

_KEY_NAME = "x-api-key"
_STAGE = "v1"
# Retried only while a new role's trust or grant, or a new usage-plan key, is not yet honoured.
_NOT_YET = ("States.TaskFailed", "Events.ConnectionResource.AccessDenied",
            "States.Http.StatusCode.403")
_ECHO_KEY = '{"key":"$util.escapeJavaScript($input.params().header.get(\'x-api-key\'))"}'


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, unbounded when no runner budget applies."""
    left = ctx.time_left()
    return float("inf") if left is None else left


def _teardown(undo, *gone_codes: str):
    """Cleanup that treats only ``gone_codes`` as already deleted and raises anything else."""

    def _undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _settle(ctx, read, ok, what: str):
    deadline = time.monotonic() + max(5.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still {value!r} at the end of its wait")
        time.sleep(2)


def _stage_needing_key(ctx, key: str) -> str:
    """POST /echo on a REST stage that admits only callers presenting ``key``; it echoes the key."""
    apigw = ctx.client("apigateway")
    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-httpref-api-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api), "NotFoundException"))
    root = [r for r in apigw.get_resources(restApiId=api)["items"] if r["path"] == "/"][0]["id"]
    echo = apigw.create_resource(restApiId=api, parentId=root, pathPart="echo")["id"]
    common = {"restApiId": api, "resourceId": echo, "httpMethod": "POST"}
    apigw.put_method(**common, authorizationType="NONE", apiKeyRequired=True)
    apigw.put_integration(**common, type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(**common, statusCode="200")
    apigw.put_integration_response(**common, statusCode="200",
                                   responseTemplates={"application/json": _ECHO_KEY})
    apigw.create_deployment(restApiId=api, stageName=_STAGE)

    key_id = apigw.create_api_key(name=ctx.unique_name("sim2real-xsvc-httpref-key-"),
                                  enabled=True, value=key, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=key_id), "NotFoundException"))
    plan = apigw.create_usage_plan(name=ctx.unique_name("sim2real-xsvc-httpref-plan-"),
                                   apiStages=[{"apiId": api, "stage": _STAGE}],
                                   tags={"sim2real": CHECK})["id"]

    def _remove_plan():
        apigw.update_usage_plan(usagePlanId=plan, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": f"{api}:{_STAGE}"}])
        apigw.delete_usage_plan(usagePlanId=plan)

    ctx.on_cleanup(_teardown(_remove_plan, "NotFoundException"))
    apigw.create_usage_plan_key(usagePlanId=plan, keyId=key_id, keyType="API_KEY")
    return ctx.api_url(api, _STAGE) + "/echo"


def _role_for(ctx, conn_arn: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-httpref-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:InvokeHTTPEndpoint", "Resource": "*"},
        {"Effect": "Allow", "Action": "events:RetrieveConnectionCredentials",
         "Resource": conn_arn},
        {"Effect": "Allow",
         "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
         "Resource": f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:events!connection/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="invoke", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="invoke"),
                             "NoSuchEntity"))
    return arn


def _task(url: str, auth: dict | None) -> dict:
    params = {"ApiEndpoint": url, "Method": "POST", "RequestBody": {"ping": True}}
    if auth is not None:
        params["Authentication"] = auth
    return {"StartAt": "Call", "States": {"Call": {
        "Type": "Task", "Resource": "arn:aws:states:::http:invoke",
        "Parameters": params, "End": True}}}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A state machine whose HTTP Task names no EventBridge connection is refused at creation and
    never exists, while the same task given a connection is created and calls the endpoint with it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/call-https-apis.html
    """
    events = ctx.client("events")
    sfn = ctx.client("stepfunctions")
    key = secrets.token_hex(20)
    url = _stage_needing_key(ctx, key)

    conn = ctx.unique_name("sim2real-xsvc-httpref-conn-")
    conn_arn = events.create_connection(
        Name=conn, AuthorizationType="API_KEY",
        AuthParameters={"ApiKeyAuthParameters": {"ApiKeyName": _KEY_NAME, "ApiKeyValue": key}},
    )["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_connection(Name=conn),
                             "ResourceNotFoundException"))
    state = _settle(ctx, lambda: events.describe_connection(Name=conn)["ConnectionState"],
                    lambda s: s in ("AUTHORIZED", "DEAUTHORIZED"), "connection state")
    assert state == "AUTHORIZED", f"connection settled at {state!r}, expected AUTHORIZED"
    role_arn = _role_for(ctx, conn_arn)

    # Positive control: the task with its connection is accepted and reaches the endpoint.
    good = ctx.unique_name("sim2real-xsvc-httpref-sm-")
    deadline = time.monotonic() + max(10.0, min(90.0, _time_left(ctx) - 150.0))
    for attempt in range(10):
        try:
            good_arn = sfn.create_state_machine(
                name=good, roleArn=role_arn, type="EXPRESS",
                definition=json.dumps(_task(url, {"ConnectionArn": conn_arn})),
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role may not yet be assumable by the service.
            if (exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9
                    or time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=good_arn),
                             "StateMachineDoesNotExist"))
    deadline = time.monotonic() + max(10.0, min(180.0, _time_left(ctx) - 120.0))
    for attempt in range(10):
        done = sfn.start_sync_execution(stateMachineArn=good_arn, input="{}")
        if (done["status"] == "SUCCEEDED" or done.get("error") not in _NOT_YET
                or attempt == 9 or time.monotonic() > deadline):
            break
        time.sleep(min(2 ** attempt, 10))
    assert done["status"] == "SUCCEEDED", (
        f"the connected HTTP Task ended {done['status']!r} ({done.get('error')!r}), expected SUCCEEDED"
    )
    body = json.loads(done["output"]).get("ResponseBody")
    assert body == {"key": key}, (
        f"endpoint echoed fields {sorted(body) if isinstance(body, dict) else type(body).__name__} "
        "whose key differs from the connection's, expected exactly {'key': <connection key>}"
    )

    # The one change: the same task with no Authentication block.
    bare = ctx.unique_name("sim2real-xsvc-httpref-bare-")
    got = _refusal(lambda: sfn.create_state_machine(
        name=bare, roleArn=role_arn, type="EXPRESS",
        definition=json.dumps(_task(url, None)),
        tags=[{"key": "sim2real", "value": CHECK}]))
    bare_arn = good_arn.rsplit(":", 1)[0] + ":" + bare
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=bare_arn),
                             "StateMachineDoesNotExist"))
    want = ("InvalidDefinition",
            "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: The field must contain "
            "exactly one of 'InvocationConfig' or 'Authentication' at /States/Call/Parameters, "
            "SCHEMA_VALIDATION_FAILED: The field 'InvocationConfig.ConnectionArn' is required but "
            "was missing at /States/Call/Parameters'")
    assert got == want, f"an HTTP Task with no connection gave {got!r}, expected {want!r}"

    absent = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=bare_arn))
    assert absent[0] == "StateMachineDoesNotExist", (
        f"describing the refused state machine gave {absent[0]!r}, expected StateMachineDoesNotExist"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
