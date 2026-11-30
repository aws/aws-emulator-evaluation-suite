"""startsyncexecution-subtype-missing-statemachinearn-rejected."""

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

CHECK = "startsyncexecution-subtype-missing-statemachinearn-rejected"

GROUP = "integrations"

SERVICES = ["apigatewayv2", "stepfunctions"]

_SUBTYPE = "StepFunctions-StartSyncExecution"

# Two intrinsic functions, so the answer can only come from the workflow having run on the body.
_WORKFLOW = {
    "StartAt": "Compute",
    "States": {
        "Compute": {
            "Type": "Pass",
            "Parameters": {
                "label.$": "States.Format('order {} for {}', $.order, $.buyer)",
                "total.$": "States.MathAdd($.price, $.shipping)",
            },
            "End": True,
        }
    },
}


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An HTTP API refuses a StartSyncExecution subtype integration with no StateMachineArn
    mapping and stores nothing; the same integration naming the machine serves a signed POST
    with the express workflow's computed output.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-integrations-aws-services-reference.html
    """
    sfn = ctx.client("stepfunctions")
    agw = ctx.client("apigatewayv2")

    states_role = _make_role(ctx, "states.amazonaws.com", None)
    machine_name = ctx.unique_name("sim2real-xsvc-sync-")
    machine_arn = _create_express_machine(sfn, machine_name, states_role)
    ctx.on_cleanup(
        _teardown(lambda: sfn.delete_state_machine(stateMachineArn=machine_arn),
                  "StateMachineDoesNotExist")
    )

    invoke_role = _make_role(
        ctx,
        "apigateway.amazonaws.com",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "states:StartSyncExecution", "Resource": machine_arn}
            ],
        },
    )

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-syncapi-"),
        ProtocolType="HTTP",
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    try:
        agw.create_integration(
            ApiId=api_id,
            IntegrationType="AWS_PROXY",
            IntegrationSubtype=_SUBTYPE,
            PayloadFormatVersion="1.0",
            CredentialsArn=invoke_role,
            RequestParameters={"Input": "$request.body"},
        )
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(
            "CreateIntegration accepted a StartSyncExecution subtype with no StateMachineArn"
        )
    assert refused == (
        "BadRequestException",
        f"Operation: {_SUBTYPE} requires enabling passthrough, or defining all of the following "
        "parameters in the parameter mapping: [StateMachineArn]",
    ), f"the missing StateMachineArn mapping was refused as {refused!r}"

    stored = agw.get_integrations(ApiId=api_id).get("Items", [])
    assert stored == [], f"the refused integration left {len(stored)} integration(s) on the API"

    integration_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype=_SUBTYPE,
        PayloadFormatVersion="1.0",
        CredentialsArn=invoke_role,
        RequestParameters={"StateMachineArn": machine_arn, "Input": "$request.body"},
    )["IntegrationId"]
    # Only a SigV4-signed caller in this account reaches the workflow.
    agw.create_route(
        ApiId=api_id,
        RouteKey="POST /orders",
        Target=f"integrations/{integration_id}",
        AuthorizationType="AWS_IAM",
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True,
                     Tags={"sim2real": CHECK})

    body = json.dumps({"order": "A-17", "buyer": "Jane Doe", "price": 40, "shipping": 2})
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/orders"
    status, text = _post_until_served(ctx, url, body)
    assert status == 200, f"the signed POST through the subtype answered {status}: {text[:300]!r}"

    answer = json.loads(text)
    assert answer.get("status") == "SUCCEEDED", (
        f"the synchronous execution ended {answer.get('status')!r}: {text[:300]!r}"
    )
    assert answer.get("stateMachineArn") == machine_arn, (
        "the execution ran a state machine other than the one the mapping names"
    )
    assert answer.get("input") == body, (
        f"the execution input was {answer.get('input')!r}, not the posted body {body!r}"
    )
    output = json.loads(answer.get("output") or "null")
    assert output == {"label": "order A-17 for Jane Doe", "total": 42}, (
        f"the workflow output was {output!r}"
    )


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


def _make_role(ctx, service: str, policy: dict | None) -> str:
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
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(
            _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"),
                      "NoSuchEntity")
        )
    return arn


def _create_express_machine(sfn, name: str, role_arn: str) -> str:
    """Create the EXPRESS machine, waiting out the new role's trust propagation."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_WORKFLOW),
                roleArn=role_arn,
                type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _signed_post(ctx, url: str, body: str) -> tuple[int, str]:
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="POST", url=url, data=body.encode(),
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, data=body.encode(), method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post_until_served(ctx, url: str, body: str) -> tuple[int, str]:
    """POST until the route answers 200: the stage deploys and the invoke role propagates."""
    status, text = 0, ""
    for attempt in range(8):
        try:
            status, text = _signed_post(ctx, url, body)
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
