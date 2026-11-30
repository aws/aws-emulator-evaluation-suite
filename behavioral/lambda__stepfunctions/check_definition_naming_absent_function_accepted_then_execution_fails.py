"""definition-naming-absent-function-accepted-then-execution-fails."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "definition-naming-absent-function-accepted-then-execution-fails"
GROUP = "reference-boundary"
SERVICES = ['lambda', 'stepfunctions']

_TAGS = {"sim2real:managed": "true", "sim2real": "sfn-absent-function-reference"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]
_SFN_TAGLIST = [{"key": k, "value": v} for k, v in _TAGS.items()]

#: The failing handler's message. The assertion that matters is that the string survives the
#: Lambda -> Step Functions boundary byte-exactly inside a STRUCTURED cause, not its wording.
_FAIL_MESSAGE = "sim2real: required field 'targetBucket' is absent from the configuration"

#: Two inline handlers, so no deployment asset and no bootstrap bucket is involved.
_FAIL_SRC = (
    "def handler(event, context):\n"
    "    raise RuntimeError(%r)\n" % (_FAIL_MESSAGE,)
)
_OK_SRC = (
    "def handler(event, context):\n"
    "    return {'ok': True, 'echo': event}\n"
)


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=1.0, description="condition"):
    """Bounded poll on an OBSERVABLE condition — never a fixed sleep standing in for a wait."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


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
    """Create an inline-source function, retrying the wait a carve does not inherit from CFN.

    `create_function` immediately after `create_role` fails
    `InvalidParameterValueException: The role defined for the function cannot be assumed by
    Lambda` — a fresh role is not immediately assumable, and CloudFormation hides that wait. The
    bounded retry is at FIRST USE of the role, which is what makes the check correct.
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
    """Delete a log group and poll for its REAPPEARANCE. Returns 0 when it stayed gone.

    One `delete_log_group` is one ROUND, not a teardown: `delete_function` does not remove
    /aws/lambda/<fn>, and a stream buffered by an invocation that already returned can flush after
    the delete and RECREATE the group.
    """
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
    raise AssertionError(f"log group {name} kept reappearing after {rounds} delete rounds")


def _asl(target_arn: str, state: str = "InvokeProcessingLambda") -> str:
    """The one-state definition: a single LambdaInvoke task with NO Retry block.

    `retryOnServiceExceptions: false` in the CDK is exactly the ABSENCE of a `Retry` key, which is
    why nothing masks the handler's exception.
    """
    return json.dumps({"StartAt": state, "States": {state: {
        "Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
        "Parameters": {"FunctionName": target_arn, "Payload.$": "$"}, "End": True}}})


def _create_state_machine(ctx, sfn, definition, role_arn):
    name = ctx.unique_name("sim2real-scn-sm-")
    arn = sfn.create_state_machine(name=name, definition=definition, roleArn=role_arn,
                                  type="STANDARD", tags=_SFN_TAGLIST)["stateMachineArn"]
    ctx.on_cleanup(lambda: sfn.delete_state_machine(stateMachineArn=arn))
    return name, arn


def _run_to_terminal(sfn, sm_arn, *, name=None, payload='{"executionType": "scheduled"}'):
    """Start one execution and poll to a TERMINAL status. The path there is a race; the end is a fact."""
    ex = sfn.start_execution(
        stateMachineArn=sm_arn,
        name=name or ("sim2real-x-" + uuid.uuid4().hex[:12]),
        input=payload,
    )["executionArn"]
    return _poll_until(lambda: sfn.describe_execution(executionArn=ex),
                       lambda d: d["status"] != "RUNNING",
                       description=f"execution {ex} reached a terminal status")


def _history(sfn, execution_arn: str) -> list[dict]:
    """The whole history, PAGINATED and in execution order."""
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(
            executionArn=execution_arn):
        events.extend(page.get("events") or [])
    return events


_TRUST_BARRIER_TIMEOUT_S = 240


def _await_role_assumable(sfn, control_sm_arn):
    """Run control executions until one SUCCEEDS — the second wait a carve never inherits from CFN.

    A state machine is creatable the instant its role exists, but the first executions fail
    `States.TaskFailed` with the prose cause "The principal states.amazonaws.com is not authorized
    to assume the provided role" until trust propagates. Without this barrier every downstream
    failure assertion is graded against the wrong failure, and because the barrier's exit condition
    is a SUCCEEDED control it can only remove that race, never an assertion.
    """
    deadline = time.monotonic() + _TRUST_BARRIER_TIMEOUT_S
    last = {}
    while time.monotonic() < deadline:
        last = _run_to_terminal(sfn, control_sm_arn)
        if last["status"] == "SUCCEEDED":
            return last
        time.sleep(5.0)
    raise AssertionError(
        f"the control state machine never reached SUCCEEDED within {_TRUST_BARRIER_TIMEOUT_S}s, so "
        f"no downstream failure could be attributed to the handler: last status "
        f"{last.get('status')!r}, cause {(last.get('cause') or '')[:300]!r}"
    )


@tags('axis:rejection', 'concern:negative-classes', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """A definition naming a nonexistent function is ACCEPTED and ACTIVE at create time, and fails
    only when an execution reaches the task, with `Lambda.ResourceNotFoundException` — Step
    Functions never resolves a task's target before the data plane runs it."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    account = ctx.client("sts").get_caller_identity()["Account"]

    fn_role = _make_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"}])
    _, ok_arn = _create_function(ctx, lam, _OK_SRC, fn_role)
    sm_role = _make_role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": "*"}])
    absent_name = ctx.unique_name("sim2real-scn-absent-")
    absent_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{absent_name}"

    # EFFECT ABSENT, established first: nothing owns that name.
    try:
        cfg = lam.get_function_configuration(FunctionName=absent_name)
        raise AssertionError(f"the target name must not exist before the test, got {cfg!r}")
    except ClientError as exc:
        err = exc.response.get("Error", {})
        assert err.get("Code") == "ResourceNotFoundException", (
            f"probing the absent function must report ResourceNotFoundException, got {err!r}"
        )
        expected_message = f"Function not found: {absent_arn}"
        assert err.get("Message") == expected_message, (
            f"expected message {expected_message!r}, got {err.get('Message')!r}"
        )

    _, sm_absent = _create_state_machine(ctx, sfn, _asl(absent_arn), sm_role)
    desc = sfn.describe_state_machine(stateMachineArn=sm_absent)
    assert desc["status"] == "ACTIVE", (
        f"a definition naming a nonexistent function is accepted and ACTIVE — the reference is not "
        f"resolved at create time; got {desc['status']!r}"
    )
    assert json.loads(desc["definition"])["States"]["InvokeProcessingLambda"][
        "Parameters"]["FunctionName"] == absent_arn, (
        f"the unresolvable ARN must round-trip verbatim, got {desc['definition']!r}"
    )

    # POSITIVE CONTROL and barrier: an identically-shaped machine over a REAL function succeeds
    # under the same role, so the failure below is the reference and not the plumbing.
    _, sm_ok = _create_state_machine(ctx, sfn, _asl(ok_arn), sm_role)
    control = _await_role_assumable(sfn, sm_ok)
    assert control["status"] == "SUCCEEDED", f"the control machine must succeed, got {control!r}"

    got = _run_to_terminal(sfn, sm_absent)
    assert got["status"] == "FAILED", (
        f"the execution must fail once it reaches the unresolvable task, got {got['status']!r}"
    )
    assert got["error"] == "Lambda.ResourceNotFoundException", (
        f"an unresolvable function reference fails the task Lambda.ResourceNotFoundException, got "
        f"{got['error']!r} with cause {(got.get('cause') or '')[:200]!r}"
    )
    assert "output" not in got, f"a failed execution produces no output, got {got.get('output')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
