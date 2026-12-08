"""source-function-arn-condition-naming-an-alias-denies-the-function-itself."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "source-function-arn-condition-naming-an-alias-denies-the-function-itself"
GROUP = "source-function-arn"
SERVICES = ["lambda", "stepfunctions"]

_RUNTIME = "python3.13"
_ALIAS = "live"
_POLICY = "start-gated-by-source-function"

_CODE = '''
import json
import boto3
from botocore.exceptions import ClientError

sfn = boto3.client("stepfunctions")


def handler(event, context):
    try:
        sfn.describe_state_machine(stateMachineArn=event["target"])
    except ClientError as exc:
        return {"phase": "probe", "code": exc.response["Error"].get("Code")}
    try:
        out = sfn.start_execution(stateMachineArn=event["target"], name=event["run"],
                                  input=json.dumps({"batch": event["batch"]}))
    except ClientError as exc:
        e = exc.response["Error"]
        return {"phase": "start", "code": e.get("Code"), "message": e.get("Message")}
    return {"phase": "started", "arn": out["executionArn"]}
'''


def _gone_ok(undo, *missing: str):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _reap_logs(logs, group: str, budget_s: float = 120.0) -> None:
    """Remove ``group`` until three straight reads miss it; raise if it keeps coming back."""
    stop = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in listed):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"{group!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _remove_machine(sfn, arn: str, budget_s: float = 45.0) -> None:
    """Delete the machine, then read until it is DELETING or gone; a machine whose executions
    are all closed no longer assumes its role."""
    sfn.delete_state_machine(stateMachineArn=arn)
    stop = time.monotonic() + budget_s
    while True:
        try:
            state = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
            return
        if state == "DELETING":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still {state!r} {budget_s}s after deletion")
        time.sleep(2)


def _role_doc(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _gated_policy(machine_arn: str, source_arn: str) -> str:
    """Describe is ungated, so a describe that succeeds shows the policy is in effect."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:DescribeStateMachine", "Resource": machine_arn},
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn,
         "Condition": {"ArnEquals": {"lambda:SourceFunctionArn": source_arn}}},
    ]})


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _call_alias(lam, fn: str, event: dict, *, until_phase: str) -> dict:
    """Invoke the alias until its answer leaves ``until_phase``, at most 10 times.

    The handler's ungated probe fails only while the role's policy is not yet in effect.
    """
    answer: dict = {}
    for attempt in range(10):
        resp = lam.invoke(FunctionName=fn, Qualifier=_ALIAS, Payload=json.dumps(event).encode())
        answer = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"the handler raised: {answer!r}"
        if answer["phase"] != until_phase:
            return answer
        time.sleep(min(2 ** attempt, 15))
    return answer


def _make_machine(sfn, name: str, body: dict, role_arn: str) -> str:
    """Create the machine; Step Functions refuses a role it cannot assume yet, so retry that."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(body), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """lambda:SourceFunctionArn carries the unqualified function ARN: a grant naming an alias
    ARN refuses the function invoked through that alias and starts nothing, while one naming
    the unqualified ARN admits the same call.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/permissions-source-function-arn.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    logs = ctx.client("logs")
    iam_tags = [{"Key": "sim2real", "Value": CHECK}]

    sm_role = ctx.unique_name("sim2real-xsvc-sfq-sm-")
    iam.create_role(RoleName=sm_role, AssumeRolePolicyDocument=_role_doc("states.amazonaws.com"),
                    Tags=iam_tags)
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, sm_role), "NoSuchEntity"))
    sm_role_arn = iam.get_role(RoleName=sm_role)["Role"]["Arn"]

    sm_name = ctx.unique_name("sim2real-xsvc-sfq-")
    body = {"StartAt": "Keep", "States": {"Keep": {
        "Type": "Pass", "Parameters": {"kept.$": "$.batch"}, "End": True}}}
    sm_arn = _make_machine(sfn, sm_name, body, sm_role_arn)
    ctx.on_cleanup(_gone_ok(lambda: _remove_machine(sfn, sm_arn),
                            "StateMachineDoesNotExist"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", _CODE)
    package = buf.getvalue()

    def aliased_function(prefix: str, gate_on_alias: bool) -> tuple[str, str]:
        """A function with its own role, gated on its alias ARN or its unqualified ARN."""
        role = ctx.unique_name(f"sim2real-xsvc-sfq-{prefix}r-")
        iam.create_role(RoleName=role, AssumeRolePolicyDocument=_role_doc("lambda.amazonaws.com"),
                        Tags=iam_tags)
        ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
        role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
        fn = ctx.unique_name(f"sim2real-xsvc-sfq-{prefix}-")
        fn_arn = f"arn:{role_arn.split(':')[1]}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
        alias_arn = f"{fn_arn}:{_ALIAS}"
        iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=_gated_policy(
            sm_arn, alias_arn if gate_on_alias else fn_arn))
        ctx.on_cleanup(lambda: _reap_logs(logs, f"/aws/lambda/{fn}"))
        created = None
        for attempt in range(10):
            try:
                created = lam.create_function(
                    FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="gate.handler",
                    Code={"ZipFile": package}, Timeout=30, Publish=True,
                    Tags={"sim2real": CHECK})
                break
            except ClientError as exc:
                # Lambda cannot assume a role created moments ago.
                if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 10))
        ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn),
                                "ResourceNotFoundException"))
        assert created["FunctionArn"] == fn_arn, (
            f"CreateFunction returned {created['FunctionArn']!r}, expected {fn_arn!r}"
        )
        lam.get_waiter("function_active_v2").wait(
            FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
        alias = lam.create_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion=created["Version"])
        assert alias["AliasArn"] == alias_arn, (
            f"alias ARN {alias['AliasArn']!r} differs from {alias_arn!r}"
        )
        return role, fn

    _, gated_fn = aliased_function("al", gate_on_alias=True)
    _, plain_fn = aliased_function("un", gate_on_alias=False)

    admitted_run = ctx.unique_name("unqualified-")
    admitted = _call_alias(lam, plain_fn, {"target": sm_arn, "run": admitted_run, "batch": "q-2"},
                           until_phase="probe")
    assert admitted["phase"] == "started", (
        f"the function gated on its unqualified ARN was refused through its alias: {admitted!r}"
    )

    refused_run = ctx.unique_name("alias-")
    refused = _call_alias(lam, gated_fn, {"target": sm_arn, "run": refused_run, "batch": "q-1"},
                          until_phase="probe")
    assert refused["phase"] == "start", (
        f"expected the start itself to be refused once the policy applied, got {refused!r}"
    )
    # The message names the caller's session and ends with a per-request authorization id, so
    # only its stable fragments are graded.
    assert refused["code"] == "AccessDeniedException", (
        f"expected AccessDeniedException, got {refused!r}"
    )
    for fragment in ("states:StartExecution", f"/{gated_fn} ", "no identity-based policy allows"):
        assert fragment in refused["message"], (
            f"the refusal does not name {fragment!r}: {refused['message']!r}"
        )

    deadline = time.monotonic() + 60
    final = sfn.describe_execution(executionArn=admitted["arn"])
    while final["status"] == "RUNNING" and time.monotonic() < deadline:
        time.sleep(1)
        final = sfn.describe_execution(executionArn=admitted["arn"])
    assert final["status"] == "SUCCEEDED", f"the admitted execution ended {final['status']!r}"
    assert json.loads(final["output"]) == {"kept": "q-2"}, (
        f"the admitted execution's output was {final.get('output')!r}"
    )

    runs = {e["name"] for page in sfn.get_paginator("list_executions").paginate(
        stateMachineArn=sm_arn) for e in page["executions"]}
    assert runs == {admitted_run}, (
        f"executions were {sorted(runs)!r}; the refused start must have left none behind"
    )

    # With its only execution closed, a DELETING machine no longer uses its role.
    _remove_machine(sfn, sm_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
