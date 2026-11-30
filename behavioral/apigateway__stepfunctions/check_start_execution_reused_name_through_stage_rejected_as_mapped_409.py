"""start-execution-reused-name-through-stage-rejected-as-mapped-409."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-reused-name-through-stage-rejected-as-mapped-409"
GROUP = "service-integration"
SERVICES = ["apigateway", "stepfunctions"]

_STAGE = "jobs"

_DEFINITION = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}


def _trust(principal: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    })


# Error types a service answers while a newly created role's credentials or grant propagate.
_SETTLING = ("AccessDenied", "UnrecognizedClientException", "InvalidClientTokenId")


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes and raises on the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_state_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it is DELETING or gone; its executions have all
    finished, so nothing still runs under its role once deletion has started."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for attempt in range(10):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the state machine neither read DELETING nor went away after its delete")


def _make_state_machine(sfn, name: str, role_arn: str) -> str:
    """Create the state machine, retrying while Step Functions cannot yet assume the new role."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _post(ctx, url: str, payload: dict):
    """A JSON POST signed for execute-api with the caller's own keys: (status, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    data = json.dumps(payload)
    headers = {"Content-Type": "application/json"}
    req = AWSRequest(method="POST", url=url, data=data, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=data, headers=dict(req.headers.items()), timeout=30,
                         verify=ctx.http_verify)
    return resp.status_code, resp.text


def _send(ctx, url: str, payload: dict, *, startup: bool = False):
    """POST through the stage, waiting out propagation of the new stage and the integration role:
    until both settle the host may not resolve yet, and a call can answer 403/404 (stage), 500
    (role not assumable) or a refusal of the role's credentials or grant."""
    status, body = None, ""
    for attempt in range(10):
        try:
            status, body = _post(ctx, url, payload)
        except requests.exceptions.ConnectionError as exc:
            if not startup:
                raise
            status, body = None, f"connection failed: {exc}"
        settling = (status is None or status == 500 or any(t in body for t in _SETTLING)
                    or (startup and status in (403, 404)))
        if not settling:
            return status, body
        time.sleep(min(2 ** attempt, 30))
    return status, body


def _finished(sfn, arn: str) -> dict:
    """describe_execution once the execution leaves RUNNING."""
    for attempt in range(10):
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"execution still RUNNING after polling: {desc['status']!r}")


def _names(sfn, sm_arn: str) -> list:
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn)
    return sorted(e["name"] for page in pages for e in page["executions"])


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stage starting executions named by its path refuses a reused name with different input:
    StartExecution's ExecutionAlreadyExists maps to 409 and the first execution keeps its input,
    while a fresh name with that input starts and succeeds."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    ag = ctx.client("apigateway")

    sm_role = ctx.unique_name("sim2real-xsvc-smrole-")[:64]
    sm_role_arn = iam.create_role(RoleName=sm_role, AssumeRolePolicyDocument=_trust(
        "states.amazonaws.com"), Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=sm_role), "NoSuchEntity"))

    sm_name = ctx.unique_name("sim2real-xsvc-echo-")[:80]
    sm_arn = _make_state_machine(sfn, sm_name, sm_role_arn)
    ctx.on_cleanup(_teardown(lambda: _drop_state_machine(sfn, sm_arn),
                             "StateMachineDoesNotExist"))

    gw_role = ctx.unique_name("sim2real-xsvc-start-")[:64]
    gw_role_arn = iam.create_role(RoleName=gw_role, AssumeRolePolicyDocument=_trust(
        "apigateway.amazonaws.com"), Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=gw_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=gw_role, PolicyName="start-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "states:StartExecution", "Resource": sm_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=gw_role, PolicyName="start-only"), "NoSuchEntity"))

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-runs-"), description="sim2real named executions",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    runs = ag.create_resource(restApiId=api_id, parentId=root, pathPart="runs")["id"]
    leaf = ag.create_resource(restApiId=api_id, parentId=runs, pathPart="{run}")["id"]
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                  authorizationType="AWS_IAM",
                  requestParameters={"method.request.path.run": True})
    template = (
        '{"stateMachineArn": "' + sm_arn + '", "name": "$input.params(\'run\')", '
        '"input": "$util.escapeJavaScript($input.json(\'$\'))"}'
    )
    ag.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST", credentials=gw_role_arn,
        uri=f"arn:aws:apigateway:{ctx.region}:states:action/StartExecution",
        requestTemplates={"application/json": template}, passthroughBehavior="NEVER",
    )
    for code in ("200", "409"):
        ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                               statusCode=code)
    ag.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                                statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                                statusCode="409", selectionPattern="400")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/runs"
    exec_prefix = f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{sm_name}"

    status, body = _send(ctx, f"{base}/first", {"v": 1}, startup=True)
    assert status == 200, f"starting execution 'first' answered {status}: {body[:300]!r}"
    first_arn = json.loads(body)["executionArn"]
    assert first_arn == f"{exec_prefix}:first", "the started execution's ARN does not name 'first'"
    desc = _finished(sfn, first_arn)
    assert (desc["status"], json.loads(desc["input"]), json.loads(desc["output"])) == (
        "SUCCEEDED", {"v": 1}, {"v": 1}), f"execution 'first' ended {desc['status']!r}"

    status, body = _send(ctx, f"{base}/first", {"v": 2})
    assert status == 409, (
        f"reusing the name 'first' with new input answered {status}: {body[:300]!r}"
    )
    err = json.loads(body)
    assert (err["__type"].rsplit("#", 1)[-1], err["message"]) == (
        "ExecutionAlreadyExists", f"Execution Already Exists: '{first_arn}'",
    ), f"the 409 carried type {err.get('__type')!r}, a message of {len(err['message'])} chars"
    kept = sfn.describe_execution(executionArn=first_arn)
    assert json.loads(kept["input"]) == {"v": 1}, (
        f"execution 'first' now has input {kept['input']!r}"
    )
    assert _names(sfn, sm_arn) == ["first"], f"executions listed: {_names(sfn, sm_arn)!r}"

    status, body = _send(ctx, f"{base}/second", {"v": 2})
    assert status == 200, (
        f"starting 'second' with the refused input answered {status}: {body[:300]!r}"
    )
    second_arn = json.loads(body)["executionArn"]
    desc = _finished(sfn, second_arn)
    assert (desc["status"], desc["name"], json.loads(desc["input"])) == (
        "SUCCEEDED", "second", {"v": 2}), f"execution 'second' ended {desc['status']!r}"
    assert _names(sfn, sm_arn) == ["first", "second"], f"executions listed: {_names(sfn, sm_arn)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
