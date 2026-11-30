"""create-state-machine-adds-no-policy-to-its-execution-role."""
from __future__ import annotations

import io
import json
import random
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-state-machine-adds-no-policy-to-its-execution-role"
GROUP = "permissions"
SERVICES = ["iam", "lambda", "stepfunctions"]

_HANDLER = """
def handler(event, context):
    return {"product": event["x"] * event["y"]}
"""
_TAG_VALUE = "sfn-role-policies-untouched"
_POLICY_NAME = "invoke-one-function"
_TRIES = 10


def _ignore_missing(undo, *missing: str):
    """Cleanup that accepts only the resource's own not-found codes and raises on any other error."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _clear_log_group(logs, group: str, *, settled: int = 3, gap_s: float = 2.0,
                     within_s: float = 40.0) -> None:
    """Delete ``group`` until ``settled`` reads in a row miss it; raise if it keeps reappearing."""
    give_up = time.monotonic() + within_s
    misses = 0
    while misses < settled:
        groups = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in groups):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < settled:
            if time.monotonic() > give_up:
                raise AssertionError(f"log group {group!r} kept reappearing for {within_s}s")
            time.sleep(gap_s)


def _new_role(ctx, iam, service: str) -> str:
    """A tagged role that only ``service`` may assume, with no permissions; returns its name."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}])
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name


def _zip(source: str) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", source)
    return data.getvalue()


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function once Lambda can assume its new role; returns the function ARN."""
    ctx.on_cleanup(lambda: _clear_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    delay = 2.0
    for attempt in range(_TRIES):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": _TAG_VALUE})["FunctionArn"]
            break
        except ClientError as exc:
            # The execution role is refused until IAM propagation reaches Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == _TRIES - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_function(FunctionName=name),
                                   "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _role_policies(iam, role: str) -> tuple[list, list]:
    """The inline policy names and the attached managed policy ARNs of ``role``."""
    inline = [n for page in iam.get_paginator("list_role_policies").paginate(RoleName=role)
              for n in page["PolicyNames"]]
    attached = [p["PolicyArn"] for page in
                iam.get_paginator("list_attached_role_policies").paginate(RoleName=role)
                for p in page["AttachedPolicies"]]
    return sorted(inline), sorted(attached)


def _execute(sfn, machine_arn: str, payload: dict) -> dict:
    """One execution, polled until it leaves RUNNING."""
    started = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))
    limit = time.monotonic() + 120
    while True:
        state = sfn.describe_execution(executionArn=started["executionArn"])
        if state["status"] != "RUNNING":
            return state
        if time.monotonic() > limit:
            raise AssertionError(f"execution did not finish within 120s: {state['status']!r}")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateStateMachine leaves its role's policies exactly as the caller set them: the role's own
    inline grant is what lets a Lambda Task run, and no policy is generated or attached for it.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    fn_name = ctx.unique_name("sim2real-xsvc-fn-")
    fn_arn_form = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"

    sfn_role = _new_role(ctx, iam, "states.amazonaws.com")
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn_form}]}
    iam.put_role_policy(RoleName=sfn_role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=sfn_role, PolicyName=_POLICY_NAME), "NoSuchEntity"))
    sfn_role_arn = iam.get_role(RoleName=sfn_role)["Role"]["Arn"]

    fn_role = _new_role(ctx, iam, "lambda.amazonaws.com")
    fn_arn = _make_function(ctx, lam, fn_name, iam.get_role(RoleName=fn_role)["Role"]["Arn"])
    assert fn_arn == fn_arn_form, f"function ARN {fn_arn!r} is not the granted resource form"

    before = _role_policies(iam, sfn_role)
    assert before == ([_POLICY_NAME], []), f"role policies before create were {before!r}"

    definition = json.dumps({"StartAt": "Multiply", "States": {
        "Multiply": {"Type": "Task", "Resource": fn_arn, "End": True}}})
    machine = ctx.unique_name("sim2real-xsvc-sm-")
    delay = 2.0
    for attempt in range(_TRIES):
        try:
            machine_arn = sfn.create_state_machine(
                name=machine, definition=definition, roleArn=sfn_role_arn,
                tags=[{"key": "sim2real", "value": _TAG_VALUE}])["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions cannot assume a role IAM has not propagated yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == _TRIES - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    ctx.on_cleanup(_ignore_missing(lambda: sfn.delete_state_machine(stateMachineArn=machine_arn),
                                   "StateMachineDoesNotExist"))

    after_create = _role_policies(iam, sfn_role)
    assert after_create == before, (
        f"CreateStateMachine changed the role's policies from {before!r} to {after_create!r}")

    rng = random.Random(machine)
    x, y = rng.randint(2, 999), rng.randint(2, 999)
    done = _execute(sfn, machine_arn, {"x": x, "y": y})
    assert done["status"] == "SUCCEEDED", f"the Lambda Task execution ended {done['status']!r}"
    assert json.loads(done["output"]) == {"product": x * y}, (
        f"execution output is not the function's product of {x} and {y}: {done['output']!r}")

    after_run = _role_policies(iam, sfn_role)
    assert after_run == before, (
        f"running the execution changed the role's policies from {before!r} to {after_run!r}")
    document = iam.get_role_policy(RoleName=sfn_role, PolicyName=_POLICY_NAME)["PolicyDocument"]
    assert document == grant, f"the role's inline grant was rewritten to {document!r}"
    assert sfn.describe_state_machine(stateMachineArn=machine_arn)["roleArn"] == sfn_role_arn, (
        "the state machine no longer reports the role it was created with")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
