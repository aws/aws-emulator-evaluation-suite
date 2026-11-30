"""missing-required-querystring-rejected-starts-no-execution."""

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

CHECK = "missing-required-querystring-rejected-starts-no-execution"
GROUP = "integrations"
SERVICES = ["apigateway", "stepfunctions"]

_TAG = {"sim2real": "required-querystring-sfn"}

#: A Pass state echoes its input, so the execution's output proves which request started it.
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
    name = ctx.unique_name("sim2real-xsvc-rqsfn-")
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


def _signed_post(ctx, url: str) -> tuple[int | None, str]:
    """(status, text) of one SigV4-signed POST of an empty JSON object; None when nothing answered."""
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(
        method="POST", url=url, data=b"{}", headers={"Content-Type": "application/json"}
    )
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    req = urllib.request.Request(url, data=b"{}", method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=tls) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, f"no answer: {exc}"


def _executions(sfn, machine_arn: str) -> list[str]:
    """Every execution ARN of the machine, across pages."""
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
    return [e["executionArn"] for page in pages for e in page["executions"]]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST method validating a required querystring answers 400 when it is absent and its
    StartExecution integration starts nothing; with it present one execution runs on that value.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-request-validation.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    agw = ctx.client("apigateway")

    machine_role = _role(ctx, iam, "states.amazonaws.com", [])
    machine_name = ctx.unique_name("sim2real-xsvc-rqsfn-sm-")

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
    start_role = _role(
        ctx,
        iam,
        "apigateway.amazonaws.com",
        [{"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn}],
    )

    api_id = agw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-rqsfn-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = next(
        r["id"] for r in agw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    jobs_id = agw.create_resource(restApiId=api_id, parentId=root_id, pathPart="jobs")["id"]
    validator_id = agw.create_request_validator(
        restApiId=api_id, name="params-only", validateRequestParameters=True
    )["id"]
    agw.put_method(
        restApiId=api_id,
        resourceId=jobs_id,
        httpMethod="POST",
        authorizationType="AWS_IAM",
        requestValidatorId=validator_id,
        requestParameters={"method.request.querystring.batch": True},
    )
    template = json.dumps(
        {"stateMachineArn": machine_arn, "input": "{\"batch\": \"$input.params('batch')\"}"}
    )
    agw.put_integration(
        restApiId=api_id,
        resourceId=jobs_id,
        httpMethod="POST",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:states:action/StartExecution",
        credentials=start_role,
        requestTemplates={"application/json": template},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    agw.put_method_response(
        restApiId=api_id, resourceId=jobs_id, httpMethod="POST", statusCode="200"
    )
    agw.put_integration_response(
        restApiId=api_id, resourceId=jobs_id, httpMethod="POST", statusCode="200"
    )
    agw.create_deployment(restApiId=api_id, stageName="live")
    base = f"{ctx.api_url(api_id, 'live')}/jobs"

    batch = ctx.unique_name("b-")
    status, text = _wait_for(
        lambda: _signed_post(ctx, f"{base}?batch={batch}"),
        # Every backend answer maps to 200, so a refusal while the role propagates has no ARN.
        lambda r: r[0] == 200 and "executionArn" in r[1],
        what="a POST /jobs carrying batch answered with an execution",
    )
    started = time.monotonic()
    execution_arn = json.loads(text).get("executionArn", "")
    final = _wait_for(
        lambda: sfn.describe_execution(executionArn=execution_arn),
        lambda d: d["status"] != "RUNNING",
        what="the started execution finishing",
    )
    latency = time.monotonic() - started
    assert final["status"] == "SUCCEEDED", f"the execution ended {final['status']!r}"
    assert json.loads(final["input"]) == {"batch": batch}, (
        f"the execution input was {final['input']!r}, not the mapped querystring {batch!r}"
    )
    assert _executions(sfn, machine_arn) == [execution_arn], (
        "the machine's executions are not exactly the one the request started"
    )

    status, text = _signed_post(ctx, base)
    assert (status, json.loads(text)) == (
        400,
        {"message": "Missing required request parameters: [batch]"},
    ), f"a POST /jobs without batch answered {status!r}: {text[:300]!r}"

    # Hold absence well past the time the accepted request took to finish its execution.
    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        seen = _executions(sfn, machine_arn)
        assert seen == [execution_arn], (
            f"the refused request started an execution: {len(seen)} execution(s) listed"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
