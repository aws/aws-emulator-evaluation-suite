"""lambda-invoke-task-through-an-alias-reports-the-aliased-version-in-its-envelope."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-invoke-task-through-an-alias-reports-the-aliased-version-in-its-envelope"
GROUP = "execution-output"
SERVICES = ['lambda', 'stepfunctions']


def _src(label: str) -> str:
    """A handler whose return value names the code revision it belongs to."""
    return (
        "def handler(event, context):\n"
        f"    return {{'code': {label!r}, 'echo': event}}\n"
    )


def _envelope(done: dict) -> dict:
    """The parsed output of a SUCCEEDED execution."""
    assert done["status"] == "SUCCEEDED", f"the execution must succeed, got {done['status']!r}"
    return json.loads(done["output"])


@tags('axis:happy-path', 'cap:c3', 'concern:representation', 'concern:e2e', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """A lambda:invoke task naming an alias runs the version the alias points to and reports it as ExecutedVersion.

    Repointing the alias moves the next execution to the other version's code, while $LATEST holds newer code throughout.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")

    name, fn_arn = _create_function(ctx, lam, _src("one"), _lambda_role(ctx, iam))
    v1 = lam.publish_version(FunctionName=name)["Version"]
    lam.update_function_code(FunctionName=name, ZipFile=_zip_handler(_src("two")))
    lam.get_waiter("function_updated_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    v2 = lam.publish_version(FunctionName=name)["Version"]
    lam.update_function_code(FunctionName=name, ZipFile=_zip_handler(_src("latest")))
    lam.get_waiter("function_updated_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    assert v1 != v2, f"two publishes of different code must mint two versions, got {v1!r} twice"
    alias_arn = lam.create_alias(FunctionName=name, Name="live", FunctionVersion=v1)["AliasArn"]

    sm_role = _make_role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction",
         "Resource": [fn_arn, f"{fn_arn}:*"]}])
    _, sm = _create_state_machine(ctx, sfn, _asl(alias_arn), sm_role)

    latest = lam.invoke(FunctionName=name, Payload=b"{}")
    assert json.loads(latest["Payload"].read())["code"] == "latest", (
        "the unqualified function must still run the newest deployed code before the alias moves"
    )

    out = _envelope(_await_role_assumable(sfn, sm))
    assert (out["ExecutedVersion"], out["Payload"]["code"]) == (v1, "one"), (
        f"through the alias the task must run version {v1!r}'s code; got version "
        f"{out['ExecutedVersion']!r} returning {out['Payload'].get('code')!r}"
    )
    header = out["SdkHttpMetadata"]["HttpHeaders"]["X-Amz-Executed-Version"]
    assert header == v1, f"the wrapped invoke header must name version {v1!r}, got {header!r}"

    lam.update_alias(FunctionName=name, Name="live", FunctionVersion=v2)
    out = _envelope(_run_to_terminal(sfn, sm))
    assert (out["ExecutedVersion"], out["Payload"]["code"]) == (v2, "two"), (
        f"after repointing the alias the task must run version {v2!r}'s code; got version "
        f"{out['ExecutedVersion']!r} returning {out['Payload'].get('code')!r}"
    )
    assert out["Payload"]["echo"] == {"executionType": "scheduled"}, (
        f"the execution input must still reach the handler through Payload.$; got "
        f"{out['Payload']['echo']!r}"
    )
    latest = lam.invoke(FunctionName=name, Payload=b"{}")
    assert json.loads(latest["Payload"].read())["code"] == "latest", (
        "the unqualified function must still run the newest deployed code after the alias moves"
    )


_TAGS = {"sim2real:managed": "true", "sim2real": CHECK[:200]}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]
_SFN_TAGLIST = [{"key": k, "value": v} for k, v in _TAGS.items()]
_FN_CREATE_TIMEOUT_S = 240
_TRUST_BARRIER_TIMEOUT_S = 240


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=1.0, description="condition"):
    """Bounded poll on an observable condition; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _zip_handler(src: str) -> bytes:
    """A one-file deployment package built in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("handler.py", src)
    return buf.getvalue()


def _make_role(ctx, iam, service, statements):
    """One tagged role trusted by one AWS service with one inline policy; cleanups registered LIFO."""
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _lambda_role(ctx, iam):
    """The functions' execution role: CloudWatch Logs only."""
    return _make_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"}])


def _create_function(ctx, lam, src, role_arn, **extra):
    """Create an inline-source function, retrying while a fresh role is not yet assumable."""
    name = ctx.unique_name("sim2real-scn-fn-")
    deadline = time.monotonic() + _FN_CREATE_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="handler.handler", Code={"ZipFile": _zip_handler(src)},
                Timeout=20, Tags=_TAGS, **extra,
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            last = exc.response["Error"]
            time.sleep(5.0)
            continue
        # LIFO: the log group's reap is registered first so it runs after the function's delete.
        ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
        ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                                 "ResourceNotFoundException"))
        lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
        return name, arn
    raise AssertionError(
        f"no Lambda became creatable within {_FN_CREATE_TIMEOUT_S}s; last error {last!r}"
    )


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _asl(target_arn: str, state: str = "InvokeProcessingLambda") -> str:
    """A one-state definition: a single LambdaInvoke task with no Retry block."""
    return json.dumps({"StartAt": state, "States": {state: {
        "Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
        "Parameters": {"FunctionName": target_arn, "Payload.$": "$"}, "End": True}}})


def _create_state_machine(ctx, sfn, definition, role_arn):
    """A tagged STANDARD state machine; its delete is registered at once."""
    name = ctx.unique_name("sim2real-scn-sm-")
    arn = sfn.create_state_machine(name=name, definition=definition, roleArn=role_arn,
                                   type="STANDARD", tags=_SFN_TAGLIST)["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return name, arn


def _run_to_terminal(sfn, sm_arn, *, name=None, payload='{"executionType": "scheduled"}'):
    """Start one execution and poll it to a terminal status."""
    ex = sfn.start_execution(
        stateMachineArn=sm_arn,
        name=name or ("sim2real-x-" + uuid.uuid4().hex[:12]),
        input=payload,
    )["executionArn"]
    return _poll_until(lambda: sfn.describe_execution(executionArn=ex),
                       lambda d: d["status"] != "RUNNING",
                       description=f"execution {ex} reached a terminal status")


def _await_role_assumable(sfn, control_sm_arn, *, payload='{"executionType": "scheduled"}'):
    """Run control executions until one SUCCEEDS: a new role is not assumable by Step Functions at once."""
    deadline = time.monotonic() + _TRUST_BARRIER_TIMEOUT_S
    last = {}
    while time.monotonic() < deadline:
        last = _run_to_terminal(sfn, control_sm_arn, payload=payload)
        if last["status"] == "SUCCEEDED":
            return last
        time.sleep(5.0)
    raise AssertionError(
        f"the control state machine never reached SUCCEEDED within {_TRUST_BARRIER_TIMEOUT_S}s: "
        f"last status {last.get('status')!r}, cause {(last.get('cause') or '')[:300]!r}"
    )



if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
