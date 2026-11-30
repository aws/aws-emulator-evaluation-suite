"""deploy-macro-failure-status-rejects-the-change-set."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-macro-failure-status-rejects-the-change-set"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = {"Key": "sim2real", "Value": "macro-failure-status"}

# The macro answers with the status the Outcome parameter names and marks the template it returns.
_MACRO_SOURCE = '''
def handler(event, context):
    values = event["templateParameterValues"]
    fragment = event["fragment"]
    fragment.setdefault("Outputs", {})["MacroRan"] = {"Value": values["Marker"]}
    return {
        "requestId": event["requestId"],
        "status": values["Outcome"],
        "fragment": fragment,
        "errorMessage": "outcome refused " + values["Marker"],
    }
'''


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it gone, else raise."""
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _deadline(ctx, want_s: float, floor_s: float = 30.0) -> float:
    """A monotonic deadline of ``want_s`` capped by the runner's remaining budget, never below a floor."""
    left = ctx.time_left()
    span = want_s if left is None else max(floor_s, min(want_s, left - 20.0))
    return time.monotonic() + span


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _stack_gone(cfn, stack_id: str, until: float) -> None:
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > until:
            raise AssertionError(f"stack {stack_id!r} did not delete; last status {status!r}")
        time.sleep(2)


def _delete_stack(ctx, cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    _stack_gone(cfn, stack_id, _deadline(ctx, 240.0, floor_s=20.0))


def _stack_settles(ctx, cfn, stack_id: str) -> str:
    until = _deadline(ctx, 300.0)
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > until:
            raise AssertionError(f"stack {stack_id!r} still {status!r} at the deadline")
        time.sleep(2)


def _change_set_settles(ctx, cfn, cs_arn: str) -> dict:
    until = _deadline(ctx, 240.0)
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_arn)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > until:
            raise AssertionError(f"change set still {desc['Status']!r} at the deadline")
        time.sleep(2)


def _as_dict(body) -> dict:
    return body if isinstance(body, dict) else json.loads(body)


def _macro(ctx) -> tuple[str, object]:
    """Register a macro backed by a new function; returns its name and the CloudFormation client."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cfn = ctx.client("cloudformation")

    role_name = ctx.unique_name("sim2real-xsvc-macro-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-xsvc-macro-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    code = _zip(_MACRO_SOURCE)
    until = _deadline(ctx, 90.0)
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.12", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": code}, Timeout=30,
                Tags={_TAG["Key"]: _TAG["Value"]},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                attempt == 9 or time.monotonic() > until
            ):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.add_permission(
        FunctionName=fn_name, StatementId="cloudformation-macro",
        Action="lambda:InvokeFunction", Principal="cloudformation.amazonaws.com",
        SourceAccount=ctx.account,
    )

    macro_name = re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("sim2realxsvcmacro"))
    registration = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Macro": {
                "Type": "AWS::CloudFormation::Macro",
                "Properties": {"Name": macro_name, "FunctionName": fn_arn},
            }
        },
    }
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-macro-reg-"),
        TemplateBody=json.dumps(registration), Tags=[_TAG],
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(ctx, cfn, stack_id))
    status = _stack_settles(ctx, cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the macro registration stack ended {status!r}"
    return macro_name, cfn


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A macro answering status FAILURE fails the change set, which then cannot be executed,
    while the same macro answering SUCCESS is accepted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-author.html
    """
    macro_name, cfn = _macro(ctx)
    consumer = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Transform": [macro_name],
        "Parameters": {"Outcome": {"Type": "String"}, "Marker": {"Type": "String"}},
        "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    })

    def submit(outcome: str, marker: str) -> dict:
        created = cfn.create_change_set(
            StackName=ctx.unique_name("sim2real-xsvc-macro-use-"), ChangeSetName="probe",
            ChangeSetType="CREATE", TemplateBody=consumer, Tags=[_TAG],
            Capabilities=["CAPABILITY_AUTO_EXPAND"],
            Parameters=[{"ParameterKey": "Outcome", "ParameterValue": outcome},
                        {"ParameterKey": "Marker", "ParameterValue": marker}],
        )
        ctx.on_cleanup(lambda sid=created["StackId"]: _delete_stack(ctx, cfn, sid))
        return created

    ok_marker = "ok-" + ctx.unique_name("m")[-8:]
    ok = submit("SUCCESS", ok_marker)
    ok_desc = _change_set_settles(ctx, cfn, ok["Id"])
    assert ok_desc["Status"] == "CREATE_COMPLETE", (
        f"the SUCCESS control change set ended {ok_desc['Status']!r}: {ok_desc.get('StatusReason')!r}"
    )
    assert ok_desc["ExecutionStatus"] == "AVAILABLE", ok_desc["ExecutionStatus"]
    processed = _as_dict(cfn.get_template(
        StackName=ok["StackId"], ChangeSetName=ok["Id"], TemplateStage="Processed"
    )["TemplateBody"])
    assert (processed.get("Outputs") or {}).get("MacroRan") == {"Value": ok_marker}, (
        f"the control's processed template lacks the macro's output: {processed.get('Outputs')!r}"
    )

    bad_marker = "no-" + ctx.unique_name("m")[-8:]
    bad = submit("FAILURE", bad_marker)
    bad_desc = _change_set_settles(ctx, cfn, bad["Id"])
    assert bad_desc["Status"] == "FAILED", (
        f"a change set whose macro answered FAILURE ended {bad_desc['Status']!r}"
    )
    assert bad_desc["ExecutionStatus"] == "UNAVAILABLE", (
        f"the failed change set's ExecutionStatus is {bad_desc['ExecutionStatus']!r}"
    )
    assert bad_marker in (bad_desc.get("StatusReason") or ""), (
        "the failed change set's StatusReason does not carry the macro's errorMessage"
    )
    assert not bad_desc.get("Changes"), f"the failed change set lists changes {bad_desc['Changes']!r}"

    code, message = _error(lambda: cfn.execute_change_set(ChangeSetName=bad["Id"]))
    assert code == "InvalidChangeSetStatus", (
        f"executing the failed change set was refused with code {code!r}"
    )
    # The bracketed change set identifier differs per run; the text around it is fixed.
    assert message.startswith("ChangeSet [") and message.endswith(
        "] cannot be executed in its current status of [FAILED]"
    ), f"executing the failed change set was refused with message {message!r}"

    held = cfn.describe_stacks(StackName=bad["StackId"])["Stacks"][0]["StackStatus"]
    assert held == "REVIEW_IN_PROGRESS", f"the refused stack moved to {held!r}"
    pages = cfn.get_paginator("list_stack_resources").paginate(StackName=bad["StackId"])
    made = [r["LogicalResourceId"] for p in pages for r in p["StackResourceSummaries"]]
    assert made == [], f"the stack behind the failed change set holds resources {made!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
