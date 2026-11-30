"""http-api-startexecution-reused-name-with-other-input-rejected."""

from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-startexecution-reused-name-with-other-input-rejected"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "stepfunctions"]

_TAG = {"sim2real": "apigw-sfn-name-reuse"}
# A long Wait keeps the first run open while its name is reused; cleanup stops it.
_DEFINITION = {
    "StartAt": "Hold",
    "States": {"Hold": {"Type": "Wait", "Seconds": 600, "End": True}},
}


def _gone(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _trusting(iam, role, service):
    return iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
                ],
            }
        ),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]


def _stop_all(sfn, machine_arn):
    """Stop every open run of the machine and wait until each reports a closed status."""
    pages = sfn.get_paginator("list_executions").paginate(
        stateMachineArn=machine_arn, statusFilter="RUNNING"
    )
    arns = [e["executionArn"] for page in pages for e in page["executions"]]
    for arn in arns:
        try:
            sfn.stop_execution(executionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
                raise
    deadline = time.monotonic() + 60
    for arn in arns:
        while sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            if time.monotonic() > deadline:
                raise AssertionError(f"a run is still open after StopExecution: {arn}")
            time.sleep(1)


def _drop_machine(sfn, machine_arn):
    _stop_all(sfn, machine_arn)
    sfn.delete_state_machine(stateMachineArn=machine_arn)


def _post(ctx, url, body: str, run_name: str):
    """One SigV4-signed POST carrying the run name header; returns (status, text)."""
    raw = body.encode()
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    headers = {"Content-Type": "application/json", "x-run-name": run_name}
    req = AWSRequest(method="POST", url=url, data=raw, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=raw, headers=dict(req.headers), verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.text


def _warm_up(ctx, url, prefix):
    """Start runs under throwaway names until three in a row answer 200, so the route's role is
    usable on every gateway host before the graded calls; at most 10 tries with backoff."""
    delay = 1.0
    streak = 0
    last = None
    for i in range(10):
        last = _post(ctx, url, json.dumps({"warm": i}), f"{prefix}{i}")
        streak = streak + 1 if last[0] == 200 else 0
        if streak == 3:
            return
        if ctx.time_left() < delay + 30:
            break
        time.sleep(delay if streak == 0 else 0.5)
        delay = min(delay * 2, 16.0) if streak == 0 else delay
    raise AssertionError(f"the StartExecution route never answered 200 three times running; last {last!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A StartExecution route mapping the run name from a header returns the open run again for
    the same name and input, but passes back ExecutionAlreadyExists for the same name with other
    input, starting nothing; a fresh name with that input still starts a second run."""
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")
    marker = ctx.unique_name("sim2real-xsvc-run-")

    machine_role = ctx.unique_name("sim2real-xsvc-sm-role-")[:64]
    machine_role_arn = _trusting(iam, machine_role, "states.amazonaws.com")
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, machine_role), "NoSuchEntity"))
    gateway_role = ctx.unique_name("sim2real-xsvc-gw-role-")[:64]
    gateway_role_arn = _trusting(iam, gateway_role, "apigateway.amazonaws.com")
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, gateway_role), "NoSuchEntity"))

    machine_arn = None
    delay = 1.0
    for _ in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-xsvc-hold-"),
                definition=json.dumps(_DEFINITION),
                roleArn=machine_role_arn,
                type="STANDARD",
                tags=[{"key": k, "value": v} for k, v in _TAG.items()],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new execution role is refused until IAM shows its trust to Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    assert machine_arn, "the state machine was never created with its new execution role"
    ctx.on_cleanup(_gone(lambda: _drop_machine(sfn, machine_arn), "StateMachineDoesNotExist"))

    iam.put_role_policy(
        RoleName=gateway_role,
        PolicyName="start-runs",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn}
                ],
            }
        ),
    )

    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-sfnapi-"), ProtocolType="HTTP", Tags=_TAG)
    api_id = api["ApiId"]
    ctx.on_cleanup(_gone(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integ = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="StepFunctions-StartExecution",
        PayloadFormatVersion="1.0",
        CredentialsArn=gateway_role_arn,
        RequestParameters={
            "StateMachineArn": machine_arn,
            "Name": "$request.header.x-run-name",
            "Input": "$request.body",
        },
    )["IntegrationId"]
    agw.create_route(
        ApiId=api_id,
        RouteKey="POST /runs",
        Target=f"integrations/{integ}",
        AuthorizationType="AWS_IAM",
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/runs"

    name = f"{marker}-a"
    first_input = json.dumps({"order": marker, "qty": 1})
    warm = f"{marker}-w"
    _warm_up(ctx, url, warm)
    status, text = _post(ctx, url, first_input, name)
    assert status == 200, f"the first start under {name!r} must succeed, got {status}: {text!r}"
    first_arn = json.loads(text)["executionArn"]
    assert first_arn == f"{machine_arn.replace(':stateMachine:', ':execution:')}:{name}", (
        f"the run must be named by the mapped header {name!r}, got {first_arn!r}"
    )

    status, text = _post(ctx, url, first_input, name)
    assert status == 200 and json.loads(text)["executionArn"] == first_arn, (
        f"the same name and input on an open run must return that run again, got {status}: {text!r}"
    )

    other_input = json.dumps({"order": marker, "qty": 2})
    status, text = _post(ctx, url, other_input, name)
    assert status == 400, f"the same name with other input must be refused with 400, got {status}: {text!r}"
    err = json.loads(text)
    code = (err.get("__type") or "").rsplit("#", 1)[-1]
    message = err.get("message") or err.get("Message") or ""
    assert (code, message) == ("ExecutionAlreadyExists", f"Execution Already Exists: '{first_arn}'"), (
        f"expected Step Functions' ExecutionAlreadyExists naming the open run, got {(code, message)!r}"
    )

    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
    runs = {
        e["name"]: e["executionArn"]
        for page in pages
        for e in page["executions"]
        if not e["name"].startswith(warm)
    }
    assert runs == {name: first_arn}, f"only the first run may exist after the refusal, got {sorted(runs)!r}"
    kept = sfn.describe_execution(executionArn=first_arn)
    assert json.loads(kept["input"]) == json.loads(first_input), (
        f"the open run must keep its first input, got {kept['input']!r}"
    )

    fresh = f"{marker}-b"
    status, text = _post(ctx, url, other_input, fresh)
    assert status == 200, f"a fresh name with the refused input must start a run, got {status}: {text!r}"
    fresh_arn = json.loads(text)["executionArn"]
    started = sfn.describe_execution(executionArn=fresh_arn)
    assert (started["name"], json.loads(started["input"])) == (fresh, json.loads(other_input)), (
        f"the fresh run must carry its name and the second input, got {started['name']!r} {started['input']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
