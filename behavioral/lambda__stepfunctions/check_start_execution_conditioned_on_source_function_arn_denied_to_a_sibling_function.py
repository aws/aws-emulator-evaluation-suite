"""start-execution-conditioned-on-source-function-arn-denied-to-a-sibling-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-conditioned-on-source-function-arn-denied-to-a-sibling-function"
GROUP = "source-function-arn"
SERVICES = ["lambda", "stepfunctions"]

_RUNTIME = "python3.13"

_STARTER = '''
import json
import boto3
from botocore.exceptions import ClientError

states = boto3.client("stepfunctions")


def handler(event, context):
    try:
        states.describe_state_machine(stateMachineArn=event["machine"])
    except ClientError as exc:
        return {"started": False, "barrier": exc.response["Error"].get("Code"), "why": exc.response["Error"].get("Message")}
    try:
        started = states.start_execution(
            stateMachineArn=event["machine"],
            name=event["name"],
            input=json.dumps({"order": event["order"]}),
        )
    except ClientError as exc:
        err = exc.response["Error"]
        return {"started": False, "code": err.get("Code"), "message": err.get("Message")}
    return {"started": True, "executionArn": started["executionArn"]}
'''


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still reappearing after {budget_s}s")
            time.sleep(2)


def _delete_machine(sfn, arn: str, budget_s: float = 45.0) -> None:
    """Delete the machine and wait for DELETING or gone; with every execution closed it assumes
    its role no more, so the role may be removed after."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} {budget_s}s after its delete")
        time.sleep(2)


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("starter.py", source)
    return buf.getvalue()


def _trusting(principal: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    })


def _remove_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _create_function(lam, name: str, role_arn: str, code: bytes) -> str:
    """Create the function, retrying while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="starter.handler",
                Code={"ZipFile": code}, Timeout=30, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _create_machine(sfn, name: str, definition: dict, role_arn: str) -> str:
    """Create the machine, retrying while Step Functions cannot yet assume the new role."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _invoke(lam, name: str, payload: dict) -> dict:
    resp = lam.invoke(FunctionName=name, Payload=json.dumps(payload).encode())
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"{name!r} raised instead of returning: {body!r}"
    return body


def _poll_status(sfn, execution_arn: str, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A grant conditioned on lambda:SourceFunctionArn lets only the named function start an
    execution; a second function running under the very same role is refused and starts none.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/permissions-source-function-arn.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    logs = ctx.client("logs")
    role_tags = [{"Key": "sim2real", "Value": CHECK}]

    machine_role = ctx.unique_name("sim2real-xsvc-sfa-sm-")
    iam.create_role(RoleName=machine_role, AssumeRolePolicyDocument=_trusting("states.amazonaws.com"),
                    Tags=role_tags)
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, machine_role), "NoSuchEntity"))
    machine_role_arn = iam.get_role(RoleName=machine_role)["Role"]["Arn"]

    machine_name = ctx.unique_name("sim2real-xsvc-sfa-")
    definition = {"StartAt": "Echo", "States": {"Echo": {
        "Type": "Pass", "Parameters": {"seen.$": "$.order"}, "End": True}}}
    machine_arn = _create_machine(sfn, machine_name, definition, machine_role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, machine_arn),
                             "StateMachineDoesNotExist"))

    shared_role = ctx.unique_name("sim2real-xsvc-sfa-fn-")
    iam.create_role(RoleName=shared_role, AssumeRolePolicyDocument=_trusting("lambda.amazonaws.com"),
                    Tags=role_tags)
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, shared_role), "NoSuchEntity"))
    shared_role_arn = iam.get_role(RoleName=shared_role)["Role"]["Arn"]

    named = ctx.unique_name("sim2real-xsvc-sfa-named-")
    sibling = ctx.unique_name("sim2real-xsvc-sfa-sib-")
    partition = shared_role_arn.split(":")[1]
    named_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{named}"
    iam.put_role_policy(RoleName=shared_role, PolicyName="start-from-one-function",
                        PolicyDocument=json.dumps({
                            "Version": "2012-10-17",
                            "Statement": [{
                                "Effect": "Allow", "Action": "states:DescribeStateMachine",
                                "Resource": machine_arn,
                            }, {
                                "Effect": "Allow", "Action": "states:StartExecution",
                                "Resource": machine_arn,
                                "Condition": {"ArnEquals": {"lambda:SourceFunctionArn": named_arn}},
                            }],
                        }))

    code = _package(_STARTER)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{named}"))
    created_arn = _create_function(lam, named, shared_role_arn, code)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=named),
                             "ResourceNotFoundException"))
    assert created_arn == named_arn, (
        f"CreateFunction returned {created_arn!r}, not the unqualified ARN {named_arn!r}"
    )

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{sibling}"))
    _create_function(lam, sibling, shared_role_arn, code)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=sibling),
                             "ResourceNotFoundException"))

    waiter = lam.get_waiter("function_active_v2")
    for fn in (named, sibling):
        waiter.wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    named_run = ctx.unique_name("named-")
    granted = None
    for attempt in range(10):
        granted = _invoke(lam, named, {"machine": machine_arn, "name": named_run, "order": "A-1"})
        # The unconditioned statement of the new policy shows when the policy is in effect.
        if "barrier" not in granted:
            break
        time.sleep(min(2 ** attempt, 15))
    assert granted["started"] is True, f"the function the condition names was not let in: {granted!r}"

    sibling_run = ctx.unique_name("sibling-")
    refused = _invoke(lam, sibling, {"machine": machine_arn, "name": sibling_run, "order": "B-1"})
    assert refused["started"] is False, (
        f"a function the condition does not name started an execution: {refused!r}"
    )
    # The message names the caller's session and ends with a per-request authorization id, so
    # only its stable fragments are graded.
    assert refused["code"] == "AccessDeniedException", (
        f"expected AccessDeniedException, got {refused!r}"
    )
    for fragment in ("states:StartExecution", f"/{sibling} ", "no identity-based policy allows"):
        assert fragment in refused["message"], (
            f"the refusal does not name {fragment!r}: {refused['message']!r}"
        )

    done = _poll_status(sfn, granted["executionArn"])
    assert done["status"] == "SUCCEEDED", f"the admitted run ended {done['status']!r}"
    assert json.loads(done["output"]) == {"seen": "A-1"}, (
        f"the admitted run did not carry the function's input: {done.get('output')!r}"
    )

    names = {e["name"] for page in sfn.get_paginator("list_executions").paginate(
        stateMachineArn=machine_arn) for e in page["executions"]}
    assert names == {named_run}, (
        f"executions of the machine were {sorted(names)!r}; expected only the admitted run"
    )

    # Every execution is closed, so once the machine is DELETING its role is no longer used.
    _delete_machine(sfn, machine_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
