"""state-machine-definition-round-trips-without-retry-block."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "state-machine-definition-round-trips-without-retry-block"
GROUP = "definition-round-trip"
SERVICES = ['lambda', 'stepfunctions']

_TAGS = {"sim2real:managed": "true", "sim2real": "sfn-definition-round-trip"}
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


@tags('axis:happy-path', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """A LambdaInvoke state declared with no retry policy round-trips with no `Retry` key, and the
    omitted logging, tracing and encryption configurations come back as their documented defaults.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")

    fn_role = _make_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"}])
    _, fail_arn = _create_function(ctx, lam, _FAIL_SRC, fn_role)
    sm_role = _make_role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fail_arn}])
    sent = _asl(fail_arn)
    sm_name, sm_arn = _create_state_machine(ctx, sfn, sent, sm_role)

    desc = sfn.describe_state_machine(stateMachineArn=sm_arn)
    assert desc["name"] == sm_name, f"DescribeStateMachine named {desc['name']!r}, not {sm_name!r}"
    assert desc["status"] == "ACTIVE", f"a freshly created state machine is ACTIVE, got {desc['status']!r}"
    assert desc["type"] == "STANDARD", f"declared STANDARD, DescribeStateMachine says {desc['type']!r}"
    assert desc["roleArn"] == sm_role, f"roleArn did not round-trip: {desc['roleArn']!r}"

    got = json.loads(desc["definition"])
    assert got == json.loads(sent), (
        f"the ASL document did not round-trip; sent {json.loads(sent)!r}, got {got!r}"
    )
    state = got["States"]["InvokeProcessingLambda"]
    # An omission stays an omission: a default retry policy added here would swallow the
    # handler's exception.
    assert "Retry" not in state, (
        f"the LambdaInvoke state was declared with no retry policy, but the round trip added "
        f"{state.get('Retry')!r} — a synthesised Retry block masks the handler failure"
    )
    assert "Catch" not in state, f"no Catch was declared, round trip added {state.get('Catch')!r}"
    assert state["End"] is True, f"the single state must still be terminal, got {state!r}"
    assert state["Resource"] == "arn:aws:states:::lambda:invoke", (
        f"the optimized-integration resource ARN must survive verbatim, got {state['Resource']!r}"
    )
    assert state["Parameters"]["Payload.$"] == "$", (
        f"the payload path must survive as a JSONPath key, got {state['Parameters']!r}"
    )

    # Defaults are APPLIED, not absent and not null.
    assert desc["loggingConfiguration"] == {"level": "OFF", "includeExecutionData": False}, (
        f"an unspecified loggingConfiguration defaults to level OFF with includeExecutionData "
        f"False, got {desc['loggingConfiguration']!r}"
    )
    assert desc["tracingConfiguration"] == {"enabled": False}, (
        f"an unspecified tracingConfiguration defaults to disabled, got "
        f"{desc['tracingConfiguration']!r}"
    )
    assert desc["encryptionConfiguration"]["type"] == "AWS_OWNED_KEY", (
        f"an unspecified encryptionConfiguration defaults to AWS_OWNED_KEY, got "
        f"{desc['encryptionConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
