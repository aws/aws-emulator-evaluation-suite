"""definition-with-unreachable-transition-target-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "definition-with-unreachable-transition-target-rejected"
GROUP = "definition-validation"
SERVICES = ['lambda', 'stepfunctions']

_TAGS = {"sim2real:managed": "true", "sim2real": "sfn-invalid-definition-rejected"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]
_SFN_TAGLIST = [{"key": k, "value": v} for k, v in _TAGS.items()]

#: The message the failing handler raises.
_FAIL_MESSAGE = "sim2real: required field 'targetBucket' is absent from the configuration"

#: Inline handler sources, so no deployment asset and no bootstrap bucket is involved.
_FAIL_SRC = (
    "def handler(event, context):\n"
    "    raise RuntimeError(%r)\n" % (_FAIL_MESSAGE,)
)
_OK_SRC = (
    "def handler(event, context):\n"
    "    return {'ok': True, 'echo': event}\n"
)


def _error(fn):
    """Return the botocore (Error.Code, Error.Message) fn() raises; fail if fn() succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        "the call under test SUCCEEDED where real AWS refuses it — this is an "
        "over-permissiveness failure, not an error-code mismatch"
    )


def _zip_handler(src: str) -> bytes:
    """One-file deployment package built in memory — no host tooling, no temp files, no CDK asset."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("handler.py", src)
    return buf.getvalue()


def _make_role(ctx, iam, service, statements):
    """One role trusted by one AWS service with one inline policy; cleanups registered LIFO."""
    name = ctx.unique_name("sim2real-scn-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=_TAGLIST,
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"))
    return arn


_FN_CREATE_TIMEOUT_S = 240


def _create_function(ctx, lam, src, role_arn):
    """Create an inline-source function, retrying the InvalidParameterValueException ("The role
    defined for the function cannot be assumed by Lambda") a just-created role produces.
    """
    name = ctx.unique_name("sim2real-scn-fn-")
    deadline = time.monotonic() + _FN_CREATE_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="handler.handler", Code={"ZipFile": _zip_handler(src)},
                Timeout=20, Tags=_TAGS,
            )["FunctionArn"]
            # ORDER IS LOAD-BEARING. on_cleanup is LIFO, so the group's reap is registered FIRST
            # and pops LAST: the function is deleted before the group, which is the only ordering
            # under which the group can stay deleted.
            ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
            ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
            lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
            return name, arn
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidParameterValueException":
                raise
            last = exc.response.get("Error", {})
            time.sleep(5.0)
    raise AssertionError(
        f"no Lambda became creatable within {_FN_CREATE_TIMEOUT_S}s; last error {last!r}"
    )


def _reap_log_group(ctx, name: str, *, rounds: int = 4) -> int:
    """Delete a log group over several rounds until it stays gone; return 0, or raise.

    A stream buffered by an invocation that already returned can flush after the delete and
    recreate the group, so one delete is not enough."""
    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                raise
        time.sleep(2.0)
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
            if any(g["logGroupName"] == name for g in page.get("logGroups") or []):
                break
        else:
            return 0
    raise RuntimeError(f"log group {name} kept reappearing after {rounds} delete rounds")


def _asl(target_arn: str, state: str = "InvokeProcessingLambda") -> str:
    """A one-state definition: a single LambdaInvoke task with no Retry block, so nothing masks
    the handler's exception."""
    return json.dumps({"StartAt": state, "States": {state: {
        "Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
        "Parameters": {"FunctionName": target_arn, "Payload.$": "$"}, "End": True}}})


def _create_state_machine(ctx, sfn, definition, role_arn):
    name = ctx.unique_name("sim2real-scn-sm-")
    arn = sfn.create_state_machine(name=name, definition=definition, roleArn=role_arn,
                                  type="STANDARD", tags=_SFN_TAGLIST)["stateMachineArn"]
    ctx.on_cleanup(lambda: sfn.delete_state_machine(stateMachineArn=arn))
    return name, arn


@tags('axis:rejection', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """A definition whose `Next` names an undefined state is refused InvalidDefinition with the
    exact MISSING_TRANSITION_TARGET / MISSING_END_STATE message, no state machine is created, and
    the repaired definition is accepted."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")

    fn_role = _make_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"}])
    _, ok_arn = _create_function(ctx, lam, _OK_SRC, fn_role)
    sm_role = _make_role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": ok_arn}])

    broken = json.dumps({"StartAt": "InvokeProcessingLambda", "States": {
        "InvokeProcessingLambda": {"Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
                                   "Parameters": {"FunctionName": ok_arn},
                                   "Next": "AStateThatIsNotDefined"}}})
    rejected_name = ctx.unique_name("sim2real-scn-sm-")
    code, message = _error(lambda: sfn.create_state_machine(
        name=rejected_name, definition=broken, roleArn=sm_role, type="STANDARD",
        tags=_SFN_TAGLIST))
    assert code == "InvalidDefinition", (
        f"a Next naming an undefined state must be refused InvalidDefinition, got {code!r}"
    )
    assert message == (
        "Invalid State Machine Definition: 'MISSING_TRANSITION_TARGET: Missing 'Next' target: "
        "AStateThatIsNotDefined at /States/InvokeProcessingLambda/Next, MISSING_END_STATE: "
        "Workflow has no terminal state at null'"), f"the InvalidDefinition message is {message!r}"

    # EFFECT ABSENT: the refused create left nothing behind under that name.
    listed = [m["name"] for page in sfn.get_paginator("list_state_machines").paginate()
              for m in page.get("stateMachines") or []]
    assert rejected_name not in listed, (
        f"the refused definition must not have created a state machine; {rejected_name!r} is in "
        f"{[n for n in listed if n.startswith('sim2real-scn-sm-')]!r}"
    )
    # POSITIVE CONTROL: the same states, the same role, one transition repaired.
    _, sm_arn = _create_state_machine(ctx, sfn, _asl(ok_arn), sm_role)
    desc = sfn.describe_state_machine(stateMachineArn=sm_arn)
    assert desc["status"] == "ACTIVE", (
        f"the repaired definition must be accepted, got {desc['status']!r} — without this the "
        f"rejection above could be an endpoint that refuses every definition"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
