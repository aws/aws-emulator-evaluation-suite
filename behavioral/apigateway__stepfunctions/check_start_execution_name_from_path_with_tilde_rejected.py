"""start-execution-name-from-path-with-tilde-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-name-from-path-with-tilde-rejected"
GROUP = "service-integration"
SERVICES = ["apigateway", "stepfunctions"]

_DEFINITION = {
    "StartAt": "Echo",
    "States": {"Echo": {"Type": "Pass", "End": True}},
}


def _discard(undo, *gone_codes):
    """Cleanup callable: undo() may only fail with one of the resource's not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _drop_api(ag, api_id):
    """DeleteRestApi is throttled per account; back off a bounded number of times."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(30, 4 * 2**attempt))


def _drop_machine(sfn, arn, wait_s):
    """Delete the state machine and wait up to ``wait_s`` until it is gone."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline, pause = time.monotonic() + wait_s, 1.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine outlived its delete by {wait_s} s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _role(ctx, iam, label, principal, statement):
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_discard(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
    if statement:
        doc = {"Version": "2012-10-17", "Statement": [statement]}
        iam.put_role_policy(RoleName=name, PolicyName="scoped", PolicyDocument=json.dumps(doc))
    return arn


def _signed(ctx, method, url, payload):
    """Send a SigV4 (execute-api) request as the run's caller; returns (status, text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    assert creds.access_key and creds.secret_key, "the run exposes no caller keys to sign with"
    body = json.dumps(payload).encode()
    req = AWSRequest(method=method, url=url, data=body,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.request(method, url, data=body, headers=dict(req.headers.items()),
                            verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.text


def _settled_start(ctx, base):
    """Start legal, freshly named executions until three in a row answer 200.

    A new integration role's credentials can work and then fail again while IAM propagates,
    so one success does not prove the route is stable. Returns (name, payload, text).
    """
    deadline, pause, streak = time.monotonic() + 240, 1.0, 0
    while True:
        name = ctx.unique_name("order-")
        payload = {"order": name, "qty": 3}
        try:
            status, text = _signed(ctx, "POST", f"{base}/{name}", payload)
        except requests.RequestException as exc:  # a fresh stage host may not resolve yet
            status, text = None, repr(exc)
        streak = streak + 1 if status == 200 else 0
        if streak == 3:
            return name, payload, text
        if time.monotonic() > deadline:
            raise AssertionError(f"{base} never settled on 200; last answer {status}: {text!r}")
        if streak == 0:
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
        else:
            time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A path parameter mapped into StartExecution's name is checked by Step Functions: a name
    holding '~' comes back through the stage as a 400 InvalidName and no execution exists,
    while a legal name from the same route starts an execution carrying the posted input."""
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    machine_role = _role(ctx, iam, "sfn", "states.amazonaws.com", None)
    machine = None
    for attempt in range(8):  # a new role is not assumable by Step Functions at once
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-xsvc-sm-"), definition=json.dumps(_DEFINITION),
                roleArn=machine_role, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(20, 2 * 2**attempt))
    ctx.on_cleanup(_discard(lambda a=machine: _drop_machine(sfn, a, 90),
                            "StateMachineDoesNotExist"))

    start_role = _role(ctx, iam, "apigw", "apigateway.amazonaws.com",
                       {"Effect": "Allow", "Action": "states:StartExecution",
                        "Resource": machine})

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-runs-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    runs = ag.create_resource(restApiId=api_id, parentId=root, pathPart="runs")["id"]
    named = ag.create_resource(restApiId=api_id, parentId=runs, pathPart="{name}")["id"]
    ag.put_method(restApiId=api_id, resourceId=named, httpMethod="POST",
                  authorizationType="AWS_IAM",
                  requestParameters={"method.request.path.name": True})
    template = (
        '{"stateMachineArn": "' + machine + '", '
        '"name": "$util.escapeJavaScript($input.params(\'name\'))", '
        '"input": "$util.escapeJavaScript($input.json(\'$\'))"}'
    )
    ag.put_integration(restApiId=api_id, resourceId=named, httpMethod="POST", type="AWS",
                       integrationHttpMethod="POST",
                       uri=f"arn:aws:apigateway:{ctx.region}:states:action/StartExecution",
                       credentials=start_role, passthroughBehavior="NEVER",
                       requestTemplates={"application/json": template})
    for status in ("200", "400"):
        ag.put_method_response(restApiId=api_id, resourceId=named, httpMethod="POST",
                               statusCode=status)
    ag.put_integration_response(restApiId=api_id, resourceId=named, httpMethod="POST",
                                statusCode="200")
    # For an AWS service integration the pattern is matched against the backend's status code.
    ag.put_integration_response(restApiId=api_id, resourceId=named, httpMethod="POST",
                                statusCode="400", selectionPattern="4\\d{2}")
    ag.create_deployment(restApiId=api_id, stageName="v1")
    base = f"{ctx.api_url(api_id, 'v1')}/runs"

    legal, payload, text = _settled_start(ctx, base)
    started = json.loads(text)
    assert started.get("executionArn", "").endswith(f":{legal}"), (
        f"the legal name did not start a named execution: {text[:300]!r}")

    bad = f"{legal}~late"
    status, text = _signed(ctx, "POST", f"{base}/{bad}", {"order": bad, "qty": 1})
    assert status == 400, f"the '~' name answered {status}, expected 400: {text[:300]!r}"
    refusal = json.loads(text)
    got = (refusal.get("__type", "").rsplit("#", 1)[-1], refusal.get("message"))
    assert got == ("InvalidName", f"Invalid Name: '{bad}'"), (
        f"Step Functions' refusal reached the caller as {got!r}")

    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine)
    names = {e["name"] for page in pages for e in page["executions"]}
    assert bad not in names, f"an execution named {bad!r} exists after the refusal: {names!r}"
    assert legal in names, f"the legal execution is missing from {sorted(names)!r}"

    described = sfn.describe_execution(executionArn=started["executionArn"])
    assert json.loads(described["input"]) == payload, (
        f"the execution's input is {described['input']!r}, expected the posted {payload!r}")

    # Deleted here rather than only in teardown: a STANDARD machine stays DELETING for a
    # while, and its role must outlive it.
    _drop_machine(sfn, machine, 240)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
