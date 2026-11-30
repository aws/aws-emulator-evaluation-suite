"""signed-caller-account-and-path-ticket-reach-execution-input."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "signed-caller-account-and-path-ticket-reach-execution-input"
GROUP = "start-execution-mapping"
SERVICES = ["apigateway", "stepfunctions"]

_STAGE = "prod"
_ECHO = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}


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


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole",
        }],
    })


def _role_gone(iam, role: str, policies: tuple[str, ...]) -> None:
    for name in policies:
        _teardown(lambda n=name: iam.delete_role_policy(RoleName=role, PolicyName=n),
                  "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _machine_gone(sfn, arn: str) -> None:
    """Deletes the state machine; once it is DELETING with no running execution, nothing uses its
    role any more, so the role's own teardown may follow.
    """
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    for _ in range(10):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not running:
            return
        time.sleep(3)
    raise AssertionError("the state machine was not deleting, or still ran an execution")


def _api_gone(apigw, api_id: str) -> None:
    """Deletes the REST API, backing off on the per-account DeleteRestApi throttle (six tries)."""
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
            time.sleep(2 ** attempt)


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried while IAM has not yet made the new role assumable by states."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(_ECHO), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _signed_post(ctx, creds, url: str, body: str):
    req = AWSRequest(
        method="POST", url=url, data=body.encode(), headers={"Content-Type": "application/json"}
    )
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return requests.post(
        url, data=body.encode(), headers=dict(req.headers), verify=ctx.http_verify, timeout=30
    )


def _started(ctx, creds, url: str, body: str):
    """The first 200. A fresh stage, and an integration role IAM is still propagating
    (500 before Step Functions is called, 502 when it refuses), need retries.
    """
    last = None
    for attempt in range(8):
        try:
            resp = _signed_post(ctx, creds, url, body)
            if resp.status_code == 200:
                return resp
            if resp.status_code not in (403, 500, 502):
                break
            last = (resp.status_code, resp.text[:200])
        except requests.ConnectionError as exc:
            last = f"connection error: {exc!r}"[:200]
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"the stage never started an execution; last: {last!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A SigV4-signed POST to /tickets/{ticket} starts an execution named by the path segment whose
    input carries the caller's account from $context.identity, the verb and the posted body.
    """
    apigw = ctx.client("apigateway")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    machine_role = ctx.unique_name("sim2real-xsvc-tkm-")[:64]
    iam.create_role(RoleName=machine_role, AssumeRolePolicyDocument=_trust("states.amazonaws.com"),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _role_gone(iam, machine_role, ()))

    machine_name = ctx.unique_name("sim2real-xsvc-tickets-")
    machine_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"

    gateway_role = ctx.unique_name("sim2real-xsvc-tkg-")[:64]
    iam.create_role(RoleName=gateway_role, AssumeRolePolicyDocument=_trust("apigateway.amazonaws.com"),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _role_gone(iam, gateway_role, ("start-ticket-run",)))
    iam.put_role_policy(
        RoleName=gateway_role, PolicyName="start-ticket-run",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn,
            }],
        }),
    )

    created = _create_machine(sfn, machine_name, f"arn:aws:iam::{ctx.account}:role/{machine_role}")
    ctx.on_cleanup(lambda: _machine_gone(sfn, created))
    assert created == machine_arn, "CreateStateMachine returned an ARN other than the named one"

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-tickets-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _api_gone(apigw, api_id))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    tickets = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="tickets")["id"]
    ticket = apigw.create_resource(restApiId=api_id, parentId=tickets, pathPart="{ticket}")["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=ticket, httpMethod="POST", authorizationType="AWS_IAM",
        requestParameters={"method.request.path.ticket": True},
    )
    execution_input = (
        '{\\"ticket\\": \\"$input.params(\'ticket\')\\", '
        '\\"account\\": \\"$context.identity.accountId\\", '
        '\\"verb\\": \\"$context.httpMethod\\", '
        '\\"order\\": $util.escapeJavaScript($input.json(\'$\'))}'
    )
    template = (
        "{"
        f'"stateMachineArn": "{machine_arn}", '
        "\"name\": \"$input.params('ticket')\", "
        f'"input": "{execution_input}"'
        "}"
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=ticket, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:states:action/StartExecution",
        credentials=f"arn:aws:iam::{ctx.account}:role/{gateway_role}",
        passthroughBehavior="NEVER",
        requestTemplates={"application/json": template},
    )
    for status in ("200", "502"):
        apigw.put_method_response(
            restApiId=api_id, resourceId=ticket, httpMethod="POST", statusCode=status
        )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=ticket, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": '{"run": "$input.path(\'$.executionArn\')"}'},
    )
    # A StartExecution the role cannot make yet is mapped to 502 instead of the default 200.
    apigw.put_integration_response(
        restApiId=api_id, resourceId=ticket, httpMethod="POST", statusCode="502",
        selectionPattern="4\\d{2}",
        responseTemplates={"application/json": '{"run": ""}'},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    c = sts.get_session_token(DurationSeconds=900)["Credentials"]
    creds = Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])

    ticket_id = ctx.unique_name("tk-")
    order = {"item": "lamp", "count": 2, "gift": True}
    # fixed-wait: IAM exposes no condition for the integration role becoming assumable.
    time.sleep(10)
    resp = _started(ctx, creds, f"{ctx.rest_api_url(api_id, _STAGE)}/tickets/{ticket_id}",
                    json.dumps(order))
    run_arn = resp.json()["run"]
    expected_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{machine_name}:{ticket_id}"
    assert run_arn == expected_arn, (
        "the stage's reply did not carry the execution ARN named by the path ticket"
    )

    described = None
    for _ in range(20):
        described = sfn.describe_execution(executionArn=expected_arn)
        if described["status"] != "RUNNING":
            break
        time.sleep(1.5)
    assert described["status"] == "SUCCEEDED", f"execution ended {described['status']!r}"
    assert described["name"] == ticket_id, "the execution name is not the path ticket"
    seen = json.loads(described["input"])
    assert sorted(seen) == ["account", "order", "ticket", "verb"], f"input keys {sorted(seen)!r}"
    assert seen["account"] == ctx.account, (
        "$context.identity.accountId in the execution input is not the signing caller's account"
    )
    assert (seen["ticket"], seen["verb"], seen["order"]) == (ticket_id, "POST", order), (
        f"ticket/verb/order mapped as {seen['verb']!r}, {seen['order']!r}"
    )
    assert json.loads(described["output"]) == seen, "the Pass state's output differs from its input"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
