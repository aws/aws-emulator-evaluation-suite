"""startexecution-subtype-without-state-machine-arn-rejected."""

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

CHECK = "startexecution-subtype-without-state-machine-arn-rejected"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "stepfunctions"]

_TAG = {"sim2real": "startexecution-subtype-arn-required"}

#: A Pass state echoes its input, so the execution's output proves which body started it.
_MACHINE = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _wait_for(probe, done, *, what: str, limit_s: float = 90.0, every_s: float = 3.0):
    """Call ``probe`` until ``done(result)``; raise naming ``what`` and the last result."""
    deadline = time.monotonic() + limit_s
    while True:
        result = probe()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {limit_s:.0f}s, last {result!r}")
        time.sleep(every_s)


def _role(ctx, iam, principal: str, statements: list) -> str:
    """A role ``principal`` may assume, with ``statements`` inline when there are any."""
    name = ctx.unique_name("sim2real-xsvc-sfnarn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="allow",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
        ctx.on_cleanup(
            _teardown(
                lambda: iam.delete_role_policy(RoleName=name, PolicyName="allow"), "NoSuchEntity"
            )
        )
    return arn


def _signed_post(ctx, url: str, body: bytes) -> tuple[int | None, str]:
    """(status, text) of one SigV4-signed POST of ``body``; status None when nothing answered."""
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    headers = {"Content-Type": "application/json"}
    signed = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    req = urllib.request.Request(url, data=body, method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=tls) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, f"no answer: {exc}"


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An HTTP API StepFunctions-StartExecution integration needs StateMachineArn in its mapping:
    without it CreateIntegration is refused and nothing is stored, while the mapped neighbour
    starts an execution whose input is the posted body.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-integrations-aws-services-reference.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    agw = ctx.client("apigatewayv2")

    machine_role = _role(ctx, iam, "states.amazonaws.com", [])
    machine_name = ctx.unique_name("sim2real-xsvc-sfnarn-sm-")

    def create_machine():
        try:
            return sfn.create_state_machine(
                name=machine_name,
                definition=json.dumps(_MACHINE),
                roleArn=machine_role,
                type="STANDARD",
                tags=[{"key": k, "value": v} for k, v in _TAG.items()],
            )
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Step Functions.
            if exc.response["Error"]["Code"] == "AccessDeniedException":
                return None
            raise

    machine_arn = _wait_for(
        create_machine, lambda r: r is not None, what="state machine creation"
    )["stateMachineArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: sfn.delete_state_machine(stateMachineArn=machine_arn), "StateMachineDoesNotExist"
        )
    )

    invoke_role = _role(
        ctx,
        iam,
        "apigateway.amazonaws.com",
        [{"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn}],
    )

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-sfnarn-api-"), ProtocolType="HTTP", Tags=_TAG
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    code, message = _refusal(
        lambda: agw.create_integration(
            ApiId=api_id,
            IntegrationType="AWS_PROXY",
            IntegrationSubtype="StepFunctions-StartExecution",
            PayloadFormatVersion="1.0",
            CredentialsArn=invoke_role,
            RequestParameters={"Input": "$request.body"},
        )
    )
    assert (code, message) == (
        "BadRequestException",
        "Operation: StepFunctions-StartExecution requires enabling passthrough, or defining all "
        "of the following parameters in the parameter mapping: [StateMachineArn]",
    ), f"a StartExecution subtype with no StateMachineArn answered {code!r}: {message!r}"

    stored = agw.get_integrations(ApiId=api_id).get("Items", [])
    assert stored == [], f"the refused integration was stored anyway: {stored!r}"

    integration_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="StepFunctions-StartExecution",
        PayloadFormatVersion="1.0",
        CredentialsArn=invoke_role,
        RequestParameters={"StateMachineArn": machine_arn, "Input": "$request.body"},
    )["IntegrationId"]
    stored = agw.get_integration(ApiId=api_id, IntegrationId=integration_id)
    assert stored.get("RequestParameters", {}).get("StateMachineArn") == machine_arn, (
        f"the mapped integration holds parameters {stored.get('RequestParameters')!r}"
    )

    # Only a caller signing for this account can start the machine.
    agw.create_route(
        ApiId=api_id,
        RouteKey="POST /runs",
        Target=f"integrations/{integration_id}",
        AuthorizationType="AWS_IAM",
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)

    payload = {"ticket": ctx.unique_name("t-")}
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/runs"
    status, text = _wait_for(
        lambda: _signed_post(ctx, url, json.dumps(payload).encode()),
        lambda r: r[0] == 200,
        what="a signed POST /runs answered 200",
    )
    execution_arn = json.loads(text).get("executionArn", "")
    assert execution_arn.startswith(f"arn:aws:states:{ctx.region}:{ctx.account}:execution:"), (
        f"the StartExecution answer carried no execution of this account: {text[:300]!r}"
    )

    final = _wait_for(
        lambda: sfn.describe_execution(executionArn=execution_arn),
        lambda d: d["status"] != "RUNNING",
        what="the started execution finishing",
    )
    assert final["status"] == "SUCCEEDED", f"the execution ended {final['status']!r}"
    assert final["stateMachineArn"] == machine_arn, "the execution ran another state machine"
    assert json.loads(final["input"]) == payload, (
        f"the execution input was {final['input']!r}, not the posted body {payload!r}"
    )
    assert json.loads(final["output"]) == payload, (
        f"the Pass state returned {final['output']!r}, not its input {payload!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
