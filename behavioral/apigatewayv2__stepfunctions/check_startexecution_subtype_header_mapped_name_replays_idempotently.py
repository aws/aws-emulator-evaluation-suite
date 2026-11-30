"""startexecution-subtype-header-mapped-name-replays-idempotently."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "startexecution-subtype-header-mapped-name-replays-idempotently"

GROUP = "integrations"

SERVICES = ["apigatewayv2", "stepfunctions"]

# A long Wait keeps the execution open: StartExecution replays idempotently only while it runs.
_WORKFLOW = {"StartAt": "Hold", "States": {"Hold": {"Type": "Wait", "Seconds": 600, "End": True}}}


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A StartExecution subtype route names the execution from a request header; replaying the
    same name and body returns the same execution, a different body under that name is refused,
    and the workflow keeps exactly the one execution with the first body.
    """
    sfn = ctx.client("stepfunctions")
    agw = ctx.client("apigatewayv2")

    states_role = _role(ctx, "states.amazonaws.com", None)
    machine_arn = _standard_machine(sfn, ctx.unique_name("sim2real-xsvc-hold-"), states_role)
    ctx.on_cleanup(
        _teardown(lambda: sfn.delete_state_machine(stateMachineArn=machine_arn),
                  "StateMachineDoesNotExist")
    )

    invoke_role = _role(
        ctx,
        "apigateway.amazonaws.com",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn}
            ],
        },
    )

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-startapi-"), ProtocolType="HTTP",
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integration_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="StepFunctions-StartExecution",
        PayloadFormatVersion="1.0",
        CredentialsArn=invoke_role,
        RequestParameters={
            "StateMachineArn": machine_arn,
            "Name": "$request.header.x-run-name",
            "Input": "$request.body",
        },
    )["IntegrationId"]
    agw.create_route(
        ApiId=api_id,
        RouteKey="POST /runs",
        Target=f"integrations/{integration_id}",
        AuthorizationType="AWS_IAM",
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True,
                     Tags={"sim2real": CHECK})
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/runs"

    run_name = ctx.unique_name("run-")[:80]
    first_body = json.dumps({"ticket": 7, "owner": "Mary Major"})
    expected_arn = machine_arn.replace(":stateMachine:", ":execution:") + f":{run_name}"
    # Registered before the first start, so an execution the route starts is stopped either way.
    ctx.on_cleanup(_teardown(lambda: sfn.stop_execution(executionArn=expected_arn),
                             "ExecutionDoesNotExist"))

    status, text = _post_until_served(ctx, url, run_name, first_body)
    assert status == 200, f"the first signed POST answered {status}: {text[:300]!r}"
    started = json.loads(text)
    assert started.get("executionArn") == expected_arn, (
        "the execution was not named from the x-run-name header: "
        f"its ARN ends {str(started.get('executionArn')).rsplit(':', 1)[-1]!r}, not {run_name!r}"
    )

    described = sfn.describe_execution(executionArn=expected_arn)
    assert (described["name"], described["input"]) == (run_name, first_body), (
        f"DescribeExecution shows name {described['name']!r} and input {described['input']!r}"
    )

    status, text = _signed_post(ctx, url, run_name, first_body)
    assert status == 200, f"the identical replay answered {status}: {text[:300]!r}"
    replay = json.loads(text)
    assert replay == started, f"the identical replay answered {replay!r}, the first start {started!r}"

    other_body = json.dumps({"ticket": 8, "owner": "Mary Major"})
    status, text = _signed_post(ctx, url, run_name, other_body)
    assert status == 400, (
        f"a different body under a running execution's name answered {status}: {text[:300]!r}"
    )
    refusal = json.loads(text)
    assert refusal.get("message") == f"Execution Already Exists: '{expected_arn}'", (
        f"the refusal carried message {refusal.get('message')!r}"
    )

    names = [
        e["name"]
        for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
        for e in page["executions"]
    ]
    assert names == [run_name], f"the workflow holds {len(names)} execution(s) with names {names!r}"
    unchanged = sfn.describe_execution(executionArn=expected_arn)["input"]
    assert unchanged == first_body, f"the execution input became {unchanged!r}"


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _role(ctx, service: str, policy: dict | None) -> str:
    """A role ``service`` may assume, with ``policy`` inline when given; returns its ARN."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="start", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(
            _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="start"),
                      "NoSuchEntity")
        )
    return arn


def _standard_machine(sfn, name: str, role_arn: str) -> str:
    """Create the STANDARD machine, waiting out the new role's trust propagation."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_WORKFLOW),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _signed_post(ctx, url: str, run_name: str, body: str) -> tuple[int, str]:
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    headers = {"Content-Type": "application/json", "x-run-name": run_name}
    req = AWSRequest(method="POST", url=url, data=body.encode(), headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, data=body.encode(), method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def _post_until_served(ctx, url: str, run_name: str, body: str) -> tuple[int, str]:
    """POST until the route answers: the stage deploys and the invoke role propagates."""
    status, text = 0, ""
    for attempt in range(8):
        try:
            status, text = _signed_post(ctx, url, run_name, body)
        except urllib.error.URLError:
            status, text = 0, "connection not yet accepted"
        # 403 and 404 come from a stage still deploying; until the new invoke role can be
        # assumed the gateway answers 500 with no detail, so that answer is retried a few times.
        if status not in (0, 403, 404, 500):
            return status, text
        time.sleep(min(3 * (attempt + 1), 15))
    return status, text


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
