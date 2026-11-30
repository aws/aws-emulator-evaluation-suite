"""missing-required-run-header-starts-no-execution-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "missing-required-run-header-starts-no-execution-rejected"
GROUP = "request-validation"
SERVICES = ["apigateway", "stepfunctions"]

_STAGE = "main"
_HEADER = "x-run-label"
_IDLE = {"StartAt": "Hold", "States": {"Hold": {"Type": "Pass", "Result": "held", "End": True}}}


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


def _assume_doc(principal: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
        }],
    })


def _discard_role(iam, role: str, inline: str | None) -> None:
    if inline:
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=inline),
                  "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _discard_machine(sfn, arn: str) -> None:
    """Deletes the machine, then waits for DELETING with nothing running before its role goes."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    for _ in range(10):
        try:
            state = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            busy = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if state == "DELETING" and not busy:
            return
        time.sleep(3)
    raise AssertionError("the state machine never reached DELETING with no running execution")


def _discard_api(apigw, api_id: str) -> None:
    """DeleteRestApi, with backoff on its per-account throttle, at most six attempts."""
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


def _new_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried while states.amazonaws.com cannot yet assume the new role."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(_IDLE), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _call(ctx, creds, url: str, headers: dict):
    """A signed POST with an empty JSON object as its body."""
    body = b"{}"
    req = AWSRequest(method="POST", url=url, data=body,
                     headers={"Content-Type": "application/json", **headers})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return requests.post(url, data=body, headers=dict(req.headers), verify=ctx.http_verify,
                         timeout=30)


def _served(ctx, creds, url: str, headers: dict):
    """The first 200. A fresh stage, and an integration role IAM is still propagating
    (500 before Step Functions is called, 502 when it refuses), need retries.
    """
    last = None
    for attempt in range(8):
        try:
            resp = _call(ctx, creds, url, headers)
            if resp.status_code == 200:
                return resp
            if resp.status_code not in (403, 500, 502):
                break
            last = (resp.status_code, resp.text[:200])
        except requests.ConnectionError as exc:
            last = f"connection error: {exc!r}"[:200]
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"the labelled request never reached 200; last: {last!r}")


def _execution_names(sfn, arn: str) -> set[str]:
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=arn)
    return {e["name"] for page in pages for e in page["executions"]}


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """With a parameter validator, a signed POST lacking a required header is answered 400 before
    StartExecution, so the machine shows only the execution of the labelled request beside it.
    """
    apigw = ctx.client("apigateway")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    exec_role = ctx.unique_name("sim2real-xsvc-rhm-")[:64]
    iam.create_role(RoleName=exec_role, AssumeRolePolicyDocument=_assume_doc("states.amazonaws.com"),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _discard_role(iam, exec_role, None))

    name = ctx.unique_name("sim2real-xsvc-runs-")
    arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}"
    api_role = ctx.unique_name("sim2real-xsvc-rhg-")[:64]
    iam.create_role(RoleName=api_role,
                    AssumeRolePolicyDocument=_assume_doc("apigateway.amazonaws.com"),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _discard_role(iam, api_role, "start-one-machine"))
    iam.put_role_policy(
        RoleName=api_role, PolicyName="start-one-machine",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "states:StartExecution", "Resource": arn}],
        }),
    )

    machine = _new_machine(sfn, name, f"arn:aws:iam::{ctx.account}:role/{exec_role}")
    ctx.on_cleanup(lambda: _discard_machine(sfn, machine))

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-runs-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _discard_api(apigw, api_id))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    runs = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="runs")["id"]
    checker = apigw.create_request_validator(
        restApiId=api_id, name="params-only", validateRequestBody=False,
        validateRequestParameters=True,
    )["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=runs, httpMethod="POST", authorizationType="AWS_IAM",
        requestValidatorId=checker,
        requestParameters={f"method.request.header.{_HEADER}": True},
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=runs, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:states:action/StartExecution",
        credentials=f"arn:aws:iam::{ctx.account}:role/{api_role}",
        passthroughBehavior="NEVER",
        requestTemplates={
            "application/json": (
                f'{{"stateMachineArn": "{arn}", '
                f"\"name\": \"$input.params('{_HEADER}')\", \"input\": \"{{}}\"}}"
            )
        },
    )
    for status in ("200", "502"):
        apigw.put_method_response(
            restApiId=api_id, resourceId=runs, httpMethod="POST", statusCode=status
        )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=runs, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": '{"started": true}'},
    )
    # A StartExecution the role cannot make yet is mapped to 502 instead of the default 200.
    apigw.put_integration_response(
        restApiId=api_id, resourceId=runs, httpMethod="POST", statusCode="502",
        selectionPattern="4\\d{2}",
        responseTemplates={"application/json": '{"started": false}'},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.rest_api_url(api_id, _STAGE)}/runs"

    c = sts.get_session_token(DurationSeconds=900)["Credentials"]
    creds = Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])

    # fixed-wait: IAM exposes no condition for the integration role becoming assumable.
    time.sleep(10)
    first = ctx.unique_name("lbl-a-")
    ok = _served(ctx, creds, url, {_HEADER: first})
    assert ok.json() == {"started": True}, f"labelled request reply was {ok.text[:200]!r}"

    refused = _call(ctx, creds, url, {})
    assert refused.status_code == 400, (
        f"a request without {_HEADER} got {refused.status_code}: {refused.text[:200]!r}"
    )
    assert refused.json() == {"message": f"Missing required request parameters: [{_HEADER}]"}, (
        f"validator refusal body was {refused.text[:200]!r}"
    )
    assert refused.headers.get("x-amzn-ErrorType") == "BadRequestException", (
        f"x-amzn-ErrorType was {refused.headers.get('x-amzn-ErrorType')!r}"
    )

    second = ctx.unique_name("lbl-b-")
    again = _served(ctx, creds, url, {_HEADER: second})
    assert again.json() == {"started": True}, f"second labelled reply was {again.text[:200]!r}"

    names: set[str] = set()
    for _ in range(20):
        names = _execution_names(sfn, machine)
        if {first, second} <= names:
            break
        time.sleep(2)
    assert names == {first, second}, (
        f"the machine ran {len(names)} execution(s); expected exactly the two labelled ones, "
        f"missing={sorted({first, second} - names)!r} extra={sorted(names - {first, second})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
