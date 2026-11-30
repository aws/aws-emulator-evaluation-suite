"""http-task-invocation-config-connection-supplies-api-key."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-task-invocation-config-connection-supplies-api-key"
GROUP = "http-task-connection"
SERVICES = ["events", "stepfunctions"]

_HEADER = "x-order-token"
_STAGE = "live"
_STATE = "FetchOrder"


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


def _gate_endpoint(ctx, apigw, key: str, marker: str) -> str:
    """A REST API stage whose mock answers 200 with ``marker`` only when the header holds ``key``."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-api-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="order")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="NONE")
    gate = (f"#if($input.params('{_HEADER}') == \"{key}\")\n{{\"statusCode\": 200}}\n"
            "#else\n{\"statusCode\": 401}\n#end")
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": gate})
    for status, pattern, body in (
        ("200", None, json.dumps({"marker": marker})),
        ("401", "401", json.dumps({"refused": True})),
    ):
        apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                  statusCode=status, responseModels={"application/json": "Empty"})
        extra = {"selectionPattern": pattern} if pattern else {}
        apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                       statusCode=status,
                                       responseTemplates={"application/json": body}, **extra)
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    return ctx.api_url(api_id, _STAGE).rstrip("/") + "/order"


def _connection(ctx, events, key: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-conn-")
    arn = events.create_connection(
        Name=name, AuthorizationType="API_KEY",
        AuthParameters={"ApiKeyAuthParameters": {"ApiKeyName": _HEADER, "ApiKeyValue": key}},
    )["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_connection(Name=name), "ResourceNotFoundException"))
    deadline = time.monotonic() + max(20.0, min(60.0, _time_left(ctx) - 120.0))
    while True:
        state = events.describe_connection(Name=name)["ConnectionState"]
        if state == "AUTHORIZED":
            return arn
        if time.monotonic() > deadline:
            raise AssertionError(f"an API key connection must reach AUTHORIZED, still {state!r}")
        time.sleep(2)


def _role(ctx, iam, connection_arns: list[str]) -> str:
    name = ctx.unique_name("sim2real-xsvc-sfn-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:InvokeHTTPEndpoint", "Resource": "*"},
        {"Effect": "Allow", "Action": "events:RetrieveConnectionCredentials",
         "Resource": connection_arns},
        {"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
         "Resource": f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:events!connection/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="http-task", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="http-task"),
                             "NoSuchEntity"))
    return arn


def _definition(url: str, connection_arn: str) -> str:
    return json.dumps({"StartAt": _STATE, "States": {
        _STATE: {
            "Type": "Task", "Resource": "arn:aws:states:::http:invoke",
            "Parameters": {"ApiEndpoint": url, "Method": "GET",
                           "InvocationConfig": {"ConnectionArn": connection_arn}},
            "Catch": [{"ErrorEquals": ["States.Http.StatusCode.401"], "Next": "Refused"}],
            "End": True,
        },
        "Refused": {"Type": "Pass", "End": True},
    }})


def _wait_gone(ctx, sfn, arn: str) -> None:
    """Delete a state machine; wait until it is gone, or DELETING with no execution RUNNING."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 20.0))
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine {status!r} with {len(running)} running execution(s)")
        time.sleep(2)


def _state_machine(ctx, sfn, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retrying only while the fresh role is not yet assumable."""
    deadline = time.monotonic() + max(20.0, min(90.0, _time_left(ctx) - 120.0))
    attempt = 0
    while True:
        attempt += 1
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-xsvc-sm-"), definition=definition,
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "AccessDeniedException"
                    or attempt >= 10 or time.monotonic() > deadline):
                raise
            time.sleep(min(2.0 * attempt, 8.0))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _wait_gone(ctx, sfn, a), "StateMachineDoesNotExist"))
        return arn


def _run(ctx, sfn, sm_arn: str) -> dict:
    """Run to a terminal status, starting again only while the fresh role or its inline policy
    has not yet taken effect."""
    for attempt in range(1, 7):
        exec_arn = sfn.start_execution(stateMachineArn=sm_arn, input="{}")["executionArn"]
        deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 90.0))
        while True:
            desc = sfn.describe_execution(executionArn=exec_arn)
            if desc["status"] != "RUNNING":
                break
            if time.monotonic() > deadline:
                raise AssertionError("execution still RUNNING when its wait budget ran out")
            time.sleep(2)
        cause = desc.get("cause") or ""
        settling = ("AccessDenied" in (desc.get("error") or "")
                    or "not authorized to assume the provided role" in cause)
        if not (desc["status"] == "FAILED" and settling and attempt < 6 and _time_left(ctx) > 120):
            return desc
        time.sleep(min(3.0 * attempt, 10.0))
    return desc


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An HTTP Task naming its EventBridge connection through InvocationConfig sends that
    connection's API key on the request, so only the task whose connection holds the key is served.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/call-https-apis.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-target-connection-auth.html
    """
    events = ctx.client("events")
    sfn = ctx.client("stepfunctions")
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")

    key = secrets.token_hex(16)
    marker = secrets.token_hex(8)
    url = _gate_endpoint(ctx, apigw, key, marker)
    right = _connection(ctx, events, key)
    wrong = _connection(ctx, events, secrets.token_hex(16))
    role_arn = _role(ctx, iam, [right, wrong])

    served_sm = _state_machine(ctx, sfn, _definition(url, right), role_arn)
    refused_sm = _state_machine(ctx, sfn, _definition(url, wrong), role_arn)

    served = _run(ctx, sfn, served_sm)
    assert served["status"] == "SUCCEEDED", (
        f"the task holding the right key must SUCCEED; got {served['status']!r} "
        f"error={served.get('error')!r} cause={(served.get('cause') or '')[:200]!r}"
    )
    out = json.loads(served["output"])
    assert out.get("StatusCode") == 200, f"served call status: expected 200, got {out.get('StatusCode')!r}"
    assert out.get("ResponseBody") == {"marker": marker}, (
        f"served call body must be the endpoint's own answer; got {out.get('ResponseBody')!r}"
    )

    refused = _run(ctx, sfn, refused_sm)
    assert refused["status"] == "SUCCEEDED", (
        f"the 401 must be caught by the task's Catch; got {refused['status']!r} "
        f"error={refused.get('error')!r}"
    )
    caught = json.loads(refused["output"])
    assert caught.get("Error") == "States.Http.StatusCode.401", (
        f"a connection with another key must be answered 401; caught {caught.get('Error')!r}"
    )
    assert marker not in refused["output"], "the refused task received the served body"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
