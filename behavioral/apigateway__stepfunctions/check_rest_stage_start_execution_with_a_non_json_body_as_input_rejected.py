"""rest-stage-start-execution-with-a-non-json-body-as-input-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-stage-start-execution-with-a-non-json-body-as-input-rejected"
GROUP = "start-execution-input"
SERVICES = ["apigateway", "stepfunctions"]

_STAGE = "intake"
_FLOW = {"StartAt": "Hold", "States": {"Hold": {"Type": "Pass", "End": True}}}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, iam, principal, statements):
    """A role ``principal`` assumes, with ``statements`` inline; its cleanups are registered."""
    name = ctx.unique_name("sim2real-xsvc-rawin-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn):
    """Delete the machine; once it is DELETING with nothing running, its role is no longer used."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    for _ in range(30):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not running:
            return
        time.sleep(2)
    raise AssertionError("the state machine was not deleting, or still ran an execution")


def _drop_api(apigw, api_id):
    """DeleteRestApi, backing off on its documented low request rate (six attempts)."""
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


def _post(ctx, creds, url, body):
    req = AWSRequest(method="POST", url=url, data=body.encode(),
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return requests.post(url, data=body.encode(), headers=dict(req.headers), verify=ctx.http_verify,
                         timeout=30)


def _send(ctx, creds, url, body, want):
    """POST until the stage answers ``want``; a fresh stage and role answer otherwise at first."""
    last = None
    for attempt in range(9):
        try:
            resp = _post(ctx, creds, url, body)
            if resp.status_code == want:
                return resp
            last = (resp.status_code, resp.text[:200])
        except requests.ConnectionError as exc:
            last = repr(exc)[:200]
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"the stage never answered {want}; last {last!r}")


def _create_machine(ctx, sfn, name, role):
    arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}"
    for attempt in range(8):
        try:
            created = sfn.create_state_machine(
                name=name, definition=json.dumps(_FLOW), roleArn=role,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions cannot assume a role IAM has not yet propagated.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _drop_machine(sfn, arn))
    assert created == arn, f"CreateStateMachine returned {created!r}, expected {arn!r}"
    return arn


def _runs(sfn, machine):
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine)
    return sorted(e["executionArn"] for page in pages for e in page["executions"])


def _finished(sfn, arn):
    for _ in range(20):
        described = sfn.describe_execution(executionArn=arn)
        if described["status"] != "RUNNING":
            return described
        time.sleep(2)
    raise AssertionError("the run was still RUNNING 40 s after it started")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST stage that hands the raw request body to StartExecution as input gets Step Functions'
    InvalidExecutionInput as a 400 for a body that is not JSON, and no run starts; a JSON body runs.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    """
    apigw = ctx.client("apigateway")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    name = ctx.unique_name("sim2real-xsvc-rawin-")
    machine_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}"
    machine_role = _role(ctx, iam, "states.amazonaws.com", [])
    api_role = _role(ctx, iam, "apigateway.amazonaws.com", [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn},
    ])
    machine = _create_machine(ctx, sfn, name, machine_role)

    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-rawin-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api)["items"] if r["path"] == "/")
    intake = apigw.create_resource(restApiId=api, parentId=root, pathPart="intake")["id"]
    apigw.put_method(restApiId=api, resourceId=intake, httpMethod="POST",
                     authorizationType="AWS_IAM")
    request = (
        f'{{"stateMachineArn": "{machine}", '
        '"input": "$util.escapeJavaScript($input.body)"}'
    )
    apigw.put_integration(
        restApiId=api, resourceId=intake, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:states:action/StartExecution",
        credentials=api_role, passthroughBehavior="NEVER",
        requestTemplates={"application/json": request},
    )
    for status in ("200", "400"):
        apigw.put_method_response(restApiId=api, resourceId=intake, httpMethod="POST",
                                  statusCode=status)
    apigw.put_integration_response(restApiId=api, resourceId=intake, httpMethod="POST",
                                   statusCode="200")
    # A 4xx from Step Functions goes out as 400 with its own body.
    apigw.put_integration_response(restApiId=api, resourceId=intake, httpMethod="POST",
                                   statusCode="400", selectionPattern="4\\d{2}")
    apigw.create_deployment(restApiId=api, stageName=_STAGE)

    c = ctx.client("sts").get_session_token(DurationSeconds=900)["Credentials"]
    creds = Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
    url = f"{ctx.rest_api_url(api, _STAGE)}/intake"

    good = {"crate": ctx.unique_name("c-")}
    control = _send(ctx, creds, url, json.dumps(good), 200).json()["executionArn"]
    done = _finished(sfn, control)
    assert (done["status"], json.loads(done["input"])) == ("SUCCEEDED", good), (
        f"the JSON body's run ended {done['status']!r} with input {done['input']!r}"
    )

    refused = _send(ctx, creds, url, "crate=7", 400).json()
    # The relayed __type carries a protocol namespace; the error name follows its '#'.
    got = (str(refused.get("__type")).rsplit("#", 1)[-1], refused.get("message"))
    expected = (
        "Invalid State Machine Execution Input: 'Unrecognized token 'crate': was expecting "
        "(JSON String, Number, Array, Object or token 'null', 'true' or 'false')'"
    )
    assert got == ("InvalidExecutionInput", expected), (
        f"the stage relayed {sorted(refused)!r}: {got!r}"
    )
    assert _runs(sfn, machine) == [control], "the refused body started a run"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
