"""http-task-invocation-config-without-connection-arn-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-task-invocation-config-without-connection-arn-rejected"
GROUP = "http-task"
SERVICES = ["events", "stepfunctions"]

_TAG = {"sim2real": CHECK}
_STAGE = "live"
# Echo every query-string parameter the stage received as one JSON object.
_ECHO_TEMPLATE = (
    "#set($q = $input.params().querystring)\n"
    '{"query": {#foreach($k in $q.keySet())"$util.escapeJavaScript($k)": '
    '"$util.escapeJavaScript($q.get($k))"#if($foreach.hasNext), #end#end}}'
)


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, unbounded when no runner budget applies."""
    left = ctx.time_left()
    return float("inf") if left is None else left


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_left(ctx, cap_s: float) -> float:
    """A wait bound under the runner's remaining budget, never below a small floor."""
    return max(5.0, min(cap_s, _time_left(ctx) - 30.0))


def _echo_stage(ctx, apigw, name: str, key_value: str) -> str:
    """A REST API stage that demands an API key and echoes the query string it was sent."""
    api_id = apigw.create_rest_api(
        name=name, endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                     authorizationType="NONE", apiKeyRequired=True)
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": _ECHO_TEMPLATE})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    key_id = apigw.create_api_key(name=name, enabled=True, value=key_value, tags=_TAG)["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=key_id), "NotFoundException"))
    plan_id = apigw.create_usage_plan(
        name=name, apiStages=[{"apiId": api_id, "stage": _STAGE}], tags=_TAG
    )["id"]
    ctx.on_cleanup(_teardown(lambda: _delete_usage_plan(apigw, plan_id, api_id),
                             "NotFoundException"))
    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    return ctx.api_url(api_id, _STAGE)


def _delete_usage_plan(apigw, plan_id: str, api_id: str) -> None:
    """A usage plan is deletable only once no API stage is attached to it."""
    apigw.update_usage_plan(usagePlanId=plan_id, patchOperations=[
        {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}])
    apigw.delete_usage_plan(usagePlanId=plan_id)


def _connection(ctx, events, name: str, key_value: str) -> str:
    arn = events.create_connection(
        Name=name,
        AuthorizationType="API_KEY",
        AuthParameters={
            "ApiKeyAuthParameters": {"ApiKeyName": "x-api-key", "ApiKeyValue": key_value},
        },
    )["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_connection(Name=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + _wait_left(ctx, 60.0)
    while True:
        state = events.describe_connection(Name=name)["ConnectionState"]
        if state == "AUTHORIZED" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert state == "AUTHORIZED", f"the API-key connection settled in {state!r}, not AUTHORIZED"
    return arn


def _role(ctx, iam, name: str, sm_arn: str, conn_arn: str) -> str:
    partition = conn_arn.split(":")[1]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:InvokeHTTPEndpoint", "Resource": sm_arn},
        {"Effect": "Allow", "Action": "events:RetrieveConnectionCredentials",
         "Resource": conn_arn},
        {"Effect": "Allow",
         "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
         "Resource": f"arn:{partition}:secretsmanager:{ctx.region}:{ctx.account}"
                     ":secret:events!connection/*"},
    ]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="http-task", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="http-task"),
                             "NoSuchEntity"))
    return arn


def _delete_state_machine(sfn, arn: str) -> None:
    sfn.delete_state_machine(stateMachineArn=arn)
    # A deleted machine stays readable while Step Functions retires it.
    deadline = time.monotonic() + 180.0
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("the state machine was still readable 180 s after its delete")


def _create_state_machine(ctx, sfn, name: str, role_arn: str, definition: dict) -> str:
    """Create the machine, waiting out the new role's propagation to Step Functions."""
    deadline = time.monotonic() + _wait_left(ctx, 90.0)
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or (
                    time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _delete_state_machine(sfn, a))
        return arn
    raise AssertionError("Step Functions never accepted the new execution role")


def _run_once(ctx, sfn, sm_arn: str) -> dict:
    exec_arn = sfn.start_execution(stateMachineArn=sm_arn, input="{}")["executionArn"]
    deadline = time.monotonic() + _wait_left(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING" or time.monotonic() > deadline:
            return desc
        time.sleep(2)


def _run_until_wired(ctx, sfn, sm_arn: str) -> dict:
    """Run the machine until the role and the stage's key have propagated, a bounded few times."""
    desc: dict = {}
    for attempt in range(6):
        desc = _run_once(ctx, sfn, sm_arn)
        if desc["status"] == "SUCCEEDED" or _time_left(ctx) < 60:
            return desc
        time.sleep(min(2 ** (attempt + 1), 10))
    return desc

def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the definition to be refused, but it was accepted: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An HTTP Task whose InvocationConfig block names no ConnectionArn is refused at create, and
    the same task naming its connection is accepted and reaches the API-key-guarded stage.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/call-https-apis.html
    """
    events = ctx.client("events")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    name = ctx.unique_name("sim2real-xsvc-httpc-")
    token = secrets.token_hex(6)
    key_value = secrets.token_hex(20)
    url = _echo_stage(ctx, apigw, name, key_value)
    conn_arn = _connection(ctx, events, name, key_value)
    sm_arn = f"arn:{conn_arn.split(':')[1]}:states:{ctx.region}:{ctx.account}:stateMachine:{name}"
    role_arn = _role(ctx, iam, name, sm_arn, conn_arn)

    def definition(connection: dict) -> dict:
        return {
            "StartAt": "Call",
            "States": {"Call": {
                "Type": "Task", "Resource": "arn:aws:states:::http:invoke",
                "Parameters": {
                    "ApiEndpoint": url, "Method": "GET",
                    "InvocationConfig": connection,
                    "QueryParameters": {"probe": token},
                },
                "End": True,
            }},
        }

    # Exactly one thing differs from the accepted machine: InvocationConfig omits ConnectionArn.
    got = _refusal(lambda: _create_state_machine(ctx, sfn, name, role_arn, definition({})))
    assert got == ("InvalidDefinition", (
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: The field "
        "'InvocationConfig.ConnectionArn' is required but was missing at /States/Call/Parameters'"
    )), (
        f"the InvocationConfig block without ConnectionArn was refused with {got!r}"
    )
    try:
        sfn.describe_state_machine(stateMachineArn=sm_arn)
    except ClientError as exc:
        missing = exc.response["Error"]["Code"]
    else:
        missing = "the refused machine exists"
    assert missing == "StateMachineDoesNotExist", (
        f"after the refusal, reading the machine gave {missing!r}, not StateMachineDoesNotExist"
    )

    # The legal neighbour: the same block naming the connection is accepted and calls the stage.
    created = _create_state_machine(ctx, sfn, name, role_arn, definition({"ConnectionArn": conn_arn}))
    assert created == sm_arn, f"the state machine ARN has an unexpected form: {created!r}"
    desc = _run_until_wired(ctx, sfn, sm_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"the HTTP Task execution ended {desc['status']!r}: "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert out.get("StatusCode") == 200, f"the stage answered {out.get('StatusCode')!r}, not 200"
    body = out.get("ResponseBody")
    body = json.loads(body) if isinstance(body, str) else body
    assert isinstance(body, dict) and body.get("query") == {"probe": token}, (
        f"the stage echoed {body!r}, expected the task's single query parameter"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
