"""rest-api-start-sync-execution-on-a-standard-machine-rejected-while-express-answers."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-start-sync-execution-on-a-standard-machine-rejected-while-express-answers"
GROUP = "sync-execution"
SERVICES = ["apigateway", "stepfunctions"]

_TAG = {"sim2real": "apigw-sfn-sync-type"}
_DEFINITION = json.dumps({
    "StartAt": "Echo",
    "States": {"Echo": {"Type": "Pass", "Parameters": {"echo.$": "$.word"}, "End": True}},
})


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


def _role(ctx, iam, service: str, policy: dict | None) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-sync-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy:
        iam.put_role_policy(RoleName=name, PolicyName="start", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="start"), "NoSuchEntity"
        ))
    return name, arn


def _gone(ctx, sfn, arn: str) -> None:
    """Wait until the deleted machine no longer describes, within what the runner leaves."""
    deadline = time.monotonic() + max(5.0, min(300.0, (ctx.time_left() or 300.0) - 10.0))
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("a deleted state machine still describes")
        time.sleep(2)


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    _gone(ctx, sfn, arn)


def _machine(ctx, sfn, role_arn: str, kind: str) -> str:
    """A one-state machine of type ``kind``, retried while its new role propagates."""
    name = ctx.unique_name(f"sim2real-xsvc-sync-{kind.lower()}-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=_DEFINITION, roleArn=role_arn, type=kind,
                tags=[{"key": k, "value": v} for k, v in _TAG.items()],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _drop_machine(ctx, sfn, arn), "StateMachineDoesNotExist"))
    return arn


def _sync_method(ag, api_id: str, root: str, part: str, region: str, role_arn: str,
                 machine_arn: str) -> None:
    """``POST /{part}``: StartSyncExecution of ``machine_arn`` with the request body as input."""
    leaf = ag.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="POST", authorizationType="AWS_IAM")
    template = (
        '{"stateMachineArn": "' + machine_arn + '", '
        '"input": "$util.escapeJavaScript($input.json(\'$\'))"}'
    )
    ag.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST", credentials=role_arn,
        uri=f"arn:aws:apigateway:{region}:states:action/StartSyncExecution",
        requestTemplates={"application/json": template}, passthroughBehavior="NEVER",
    )
    for status, pattern in (("200", None), ("400", "4\\d{2}")):
        ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="POST", statusCode=status)
        response = {"restApiId": api_id, "resourceId": leaf, "httpMethod": "POST", "statusCode": status}
        if pattern:
            response["selectionPattern"] = pattern
        ag.put_integration_response(**response)


def _tls(verify) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url: str, payload: dict) -> tuple[int, str]:
    """``(status, body)`` of a SigV4-signed JSON POST to the stage URL ``url``."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    body = json.dumps(payload).encode()
    req = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    http_req = urllib.request.Request(url, data=body, method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(http_req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _post_until(ctx, url: str, payload: dict, want: int) -> tuple[int, str]:
    """POST until the stage answers ``want``, while the deployment and roles settle."""
    deadline = time.monotonic() + min(120.0, max(5.0, (ctx.time_left() or 120.0) - 60.0))
    while True:
        status, text = _post(ctx, url, payload)
        if status == want or time.monotonic() > deadline:
            return status, text
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A StartSyncExecution integration returns an express machine's output through the stage, and
    for a standard machine Step Functions' StateMachineTypeNotSupported reaches the caller unrun.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartSyncExecution.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    ag = ctx.client("apigateway")

    _, machine_role = _role(ctx, iam, "states.amazonaws.com", None)
    express = _machine(ctx, sfn, machine_role, "EXPRESS")
    standard = _machine(ctx, sfn, machine_role, "STANDARD")
    _, invoke_role = _role(ctx, iam, "apigateway.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "states:StartSyncExecution",
                       "Resource": [express, standard]}],
    })

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-sync-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    _sync_method(ag, api_id, root, "express", ctx.region, invoke_role, express)
    _sync_method(ag, api_id, root, "standard", ctx.region, invoke_role, standard)
    ag.create_deployment(restApiId=api_id, stageName="v1")
    base = ctx.api_url(api_id, "v1")

    status, text = _post_until(ctx, f"{base}/express", {"word": "lantern"}, 200)
    assert status == 200, f"POST /express answered {status}: {text[:300]!r}"
    answer = json.loads(text)
    assert answer.get("status") == "SUCCEEDED", f"the express run ended {answer.get('status')!r}"
    assert json.loads(answer["output"]) == {"echo": "lantern"}, (
        f"the express run's output is {answer['output']!r}, expected the echoed word"
    )

    status, text = _post_until(ctx, f"{base}/standard", {"word": "lantern"}, 400)
    assert status == 400, f"POST /standard answered {status}: {text[:300]!r}"
    refusal = json.loads(text)
    code = refusal.get("__type", "").rsplit("#", 1)[-1]
    assert (code, refusal.get("message")) == (
        "StateMachineTypeNotSupported", "This operation is not supported by this type of state machine"
    ), f"the standard machine's refusal reached the caller as {(code, refusal.get('message'))!r}"
    runs = [e for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=standard)
            for e in page["executions"]]
    assert runs == [], f"the refused call started {len(runs)} execution(s) of the standard machine"

    for arn in (express, standard):
        sfn.delete_state_machine(stateMachineArn=arn)
    for arn in (express, standard):
        _gone(ctx, sfn, arn)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
