"""http-api-startexecution-reused-execution-name-rejected-new-name-starts."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-startexecution-reused-execution-name-rejected-new-name-starts"
GROUP = "service-integration"
SERVICES = ["apigatewayv2", "stepfunctions"]

_PASS_ONLY = json.dumps({
    "StartAt": "Echo",
    "States": {"Echo": {"Type": "Pass", "End": True}},
})


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _masked(value, *ids: str) -> str:
    """``value`` for a failure message, with ARNs and the given identifiers reduced to shapes."""
    text = re.sub(r"arn:[^\s'\"]+", "<arn>", str(value))
    for ident in ids:
        if ident:
            text = text.replace(ident, "<id>")
    return text


def _teardown(undo, *not_found: str):
    """A cleanup that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _delete_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    # A STANDARD machine with closed executions stays DELETING for minutes.
    deadline = time.monotonic() + 600
    pause = 3.0
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)
    raise AssertionError("the state machine was still present 600 s after its delete")


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """Create the state machine, retrying while Step Functions cannot yet assume the role."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=_PASS_ONLY, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 15.0)
    raise AssertionError("unreachable")


def _post(ctx, url: str, payload: dict) -> tuple[int, str]:
    """One SigV4-signed POST; (status, body text), an HTTP error status included."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    data = json.dumps(payload).encode()
    signed = AWSRequest(method="POST", url=url, data=data,
                        headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    resp = requests.post(url, data=data, headers=dict(signed.headers), timeout=30,
                         verify=ctx.http_verify)
    return resp.status_code, resp.text


def _post_until_started(ctx, url: str, payload: dict) -> dict:
    """POST until the integration starts a run: a new API and a new role take effect eventually."""
    pause = 2.0
    status, text = 0, ""
    for _ in range(10):
        status, text = _post(ctx, url, payload)
        if status == 200:
            return json.loads(text)
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)
    raise AssertionError(
        f"the stage never started an execution: last answer {status} {_masked(text)}"
    )


def _terminal(sfn, arn: str) -> dict:
    for _ in range(20):
        described = sfn.describe_execution(executionArn=arn)
        if described["status"] != "RUNNING":
            return described
        time.sleep(1)
    raise AssertionError("the Pass-only execution was still RUNNING after 20 s")


def _executions(sfn, machine_arn: str, want: list[str]) -> list[str]:
    """The state machine's execution names, polled until they equal ``want`` (or time out)."""
    names: list[str] = []
    for _ in range(15):
        pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
        names = sorted(e["name"] for page in pages for e in page["executions"])
        if names == want:
            return names
        time.sleep(2)
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """Through an HTTP API StartExecution integration, a name already used by a closed execution
    is refused by Step Functions and starts nothing, while a fresh name starts a new execution.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    agw = ctx.client("apigatewayv2")

    machine_role = ctx.unique_name("sim2real-xsvc-sfnrun-")
    machine_role_arn = iam.create_role(
        RoleName=machine_role, AssumeRolePolicyDocument=_trust("states.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, machine_role), "NoSuchEntity"))

    machine_arn = _create_machine(sfn, ctx.unique_name("sim2real-xsvc-names-"), machine_role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, machine_arn),
                             "StateMachineDoesNotExist"))

    start_role = ctx.unique_name("sim2real-xsvc-agwstart-")
    start_role_arn = iam.create_role(
        RoleName=start_role, AssumeRolePolicyDocument=_trust("apigateway.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, start_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=start_role, PolicyName="start-execution",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "states:StartExecution",
                           "Resource": machine_arn}],
        }),
    )

    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-runs-"), ProtocolType="HTTP",
                         Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integration_id = agw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationSubtype="StepFunctions-StartExecution",
        PayloadFormatVersion="1.0", CredentialsArn=start_role_arn,
        RequestParameters={"StateMachineArn": machine_arn, "Name": "$request.body.run",
                           "Input": "$request.body"},
    )["IntegrationId"]
    agw.create_route(ApiId=api_id, RouteKey="POST /runs", AuthorizationType="AWS_IAM",
                     Target=f"integrations/{integration_id}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/runs"

    first_name = ctx.unique_name("order-")
    first = _post_until_started(ctx, url, {"run": first_name, "sku": "first"})
    first_arn = first["executionArn"]
    assert first_arn == f"{machine_arn.replace(':stateMachine:', ':execution:')}:{first_name}", (
        "the stage's executionArn does not name the posted run under the state machine"
    )
    done = _terminal(sfn, first_arn)
    assert done["status"] == "SUCCEEDED", f"the first run ended {done['status']!r}"
    assert json.loads(done["input"]) == {"run": first_name, "sku": "first"}, (
        f"the execution input is {done['input']!r}, not the posted body"
    )

    status, text = _post(ctx, url, {"run": first_name, "sku": "second"})
    expected_body = {
        "__type": "com.amazonaws.swf.service.v2.model#ExecutionAlreadyExists",
        "message": f"Execution Already Exists: '{first_arn}'",
    }
    assert (status, json.loads(text)) == (400, expected_body), (
        f"reusing a closed execution's name answered {status} {_masked(text)}, "
        f"expected 400 {_masked(expected_body)}"
    )
    listed = _executions(sfn, machine_arn, [first_name])
    assert listed == [first_name], f"the refused start left executions {listed!r}"
    kept = sfn.describe_execution(executionArn=first_arn)
    assert json.loads(kept["input"]) == {"run": first_name, "sku": "first"}, (
        f"the refused start rewrote the first run's input to {kept['input']!r}"
    )

    second_name = ctx.unique_name("order-")
    status, text = _post(ctx, url, {"run": second_name, "sku": "second"})
    assert status == 200, f"a fresh name answered {status} {_masked(text)}"
    second_arn = json.loads(text)["executionArn"]
    assert second_arn != first_arn, "a fresh name returned the first run's executionArn"
    assert _terminal(sfn, second_arn)["status"] == "SUCCEEDED", "the second run did not succeed"
    both = sorted([first_name, second_name])
    listed = _executions(sfn, machine_arn, both)
    assert listed == both, f"executions after the fresh start are {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
