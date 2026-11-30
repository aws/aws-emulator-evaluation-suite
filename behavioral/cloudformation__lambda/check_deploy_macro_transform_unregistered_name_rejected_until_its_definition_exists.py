"""deploy-macro-transform-unregistered-name-rejected-until-its-definition-exists."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-macro-transform-unregistered-name-rejected-until-its-definition-exists"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = {"Key": "sim2real", "Value": "macro-definition-gate"}
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

# A template-level macro: it is handed the whole template and stamps the function's description
# with the transform id and account CloudFormation reported in the event.
_MACRO_SOURCE = """
def handler(event, context):
    fragment = event["fragment"]
    props = fragment["Resources"]["Stamped"]["Properties"]
    props["Description"] = "stamped by " + event["transformId"] + " for " + event["accountId"]
    return {"requestId": event["requestId"], "status": "SUCCESS", "fragment": fragment}
"""

_TARGET_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"


def _teardown(undo, *not_found: str):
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("index.py", date_time=(2020, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        zf.writestr(info, source)
    return buf.getvalue()


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 60.0))


def _create_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the macro function, retrying only while the new role is not yet assumable."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    delay = 2.0
    for _ in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip(_MACRO_SOURCE)}, Timeout=30,
                Tags={_TAG["Key"]: _TAG["Value"]},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
    raise AssertionError("the macro function's role never became assumable by Lambda")


def _wait_stack(cfn, name: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        status = stack["StackStatus"]
        if not status.endswith("_IN_PROGRESS") and status != "REVIEW_IN_PROGRESS":
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {name} still {status} after {budget_s}s")
        time.sleep(2)


def _delete_stack(cfn, name: str) -> None:
    try:
        cfn.delete_stack(StackName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    deadline = time.monotonic() + 240
    while True:
        try:
            status = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack {name} did not delete: {status}")
        time.sleep(2)


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_change_set(cfn, stack: str, change_set: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set {change_set} still {desc['Status']} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Transform naming a macro with no definition is refused even while its function exists;
    once AWS::CloudFormation::Macro binds the name, CloudFormation invokes that function.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-author.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-mgate-")
    macro_fn = ctx.unique_name("sim2real-xsvc-mgate-macro-")
    target_fn = ctx.unique_name("sim2real-xsvc-mgate-target-")
    macro = ctx.unique_name("sim2real-xsvc-stamp-")
    def_stack = ctx.unique_name("sim2real-xsvc-mgate-def-")
    use_stack = ctx.unique_name("sim2real-xsvc-mgate-use-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=[_TAG],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{macro_fn}"))
    macro_arn = _create_function(ctx, lam, macro_fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=macro_fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=macro_fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{target_fn}"))
    consumer = json.dumps({
        "Transform": [macro],
        "Resources": {"Stamped": {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "FunctionName": target_fn,
                "Runtime": "python3.12",
                "Handler": "index.handler",
                "Role": role_arn,
                "Code": {"ZipFile": _TARGET_SOURCE},
                "Description": "written by the template",
                "Tags": [_TAG],
            },
        }},
    })

    unbound = cfn.create_change_set(
        StackName=use_stack, ChangeSetName="unbound", ChangeSetType="CREATE",
        TemplateBody=consumer, Capabilities=["CAPABILITY_AUTO_EXPAND"], Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: _delete_stack(cfn, use_stack))
    desc = _wait_change_set(cfn, use_stack, "unbound", _budget(ctx, 180.0))
    assert desc["Status"] == "FAILED", f"a change set naming an unbound macro ended {desc['Status']!r}"
    reason = desc.get("StatusReason", "")
    assert macro in reason, f"the failed change set's reason does not name the macro: {reason!r}"
    assert desc["ExecutionStatus"] == "UNAVAILABLE", (
        f"the failed change set is executable: {desc['ExecutionStatus']!r}"
    )
    code, message = _error(lambda: cfn.execute_change_set(ChangeSetName=unbound["Id"]))
    assert code == "InvalidChangeSetStatus", f"executing the failed change set gave {code!r}"
    assert message.startswith("ChangeSet [") and message.endswith(
        "] cannot be executed in its current status of [FAILED]"
    ), f"executing the failed change set gave message {message!r}"
    status = cfn.describe_stacks(StackName=use_stack)["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"the stack left review after a failed change set: {status!r}"
    code, message = _error(lambda: lam.get_function(FunctionName=target_fn))
    assert code == "ResourceNotFoundException", f"the unprocessed template's function: {code!r}"
    assert message.startswith("Function not found: arn:") and message.endswith(
        f":function:{target_fn}"
    ), f"the unprocessed template's function should not exist: {message!r}"

    cfn.create_stack(
        StackName=def_stack, Tags=[_TAG],
        TemplateBody=json.dumps({"Resources": {"Stamp": {
            "Type": "AWS::CloudFormation::Macro",
            "Properties": {"Name": macro, "FunctionName": macro_arn},
        }}}),
    )
    ctx.on_cleanup(lambda: _delete_stack(cfn, def_stack))
    status = _wait_stack(cfn, def_stack, _budget(ctx, 240.0))["StackStatus"]
    assert status == "CREATE_COMPLETE", f"macro definition stack ended {status!r}"

    cfn.create_change_set(
        StackName=use_stack, ChangeSetName="bound", ChangeSetType="CREATE",
        TemplateBody=consumer, Capabilities=["CAPABILITY_AUTO_EXPAND"], Tags=[_TAG],
    )
    desc = _wait_change_set(cfn, use_stack, "bound", _budget(ctx, 180.0))
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"the identical template, now bound, gave change set status {desc['Status']!r}"
    )
    cfn.execute_change_set(StackName=use_stack, ChangeSetName="bound")
    status = _wait_stack(cfn, use_stack, _budget(ctx, 300.0))["StackStatus"]
    assert status == "CREATE_COMPLETE", f"the bound change set's stack ended {status!r}"

    description = lam.get_function_configuration(FunctionName=target_fn).get("Description")
    want = f"stamped by {ctx.account}::{macro} for {ctx.account}"
    assert description == want, f"the macro did not process the template: {description!r} != {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
