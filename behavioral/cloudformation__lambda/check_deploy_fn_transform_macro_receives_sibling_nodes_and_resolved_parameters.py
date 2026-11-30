"""deploy-fn-transform-macro-receives-sibling-nodes-and-resolved-parameters."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fn-transform-macro-receives-sibling-nodes-and-resolved-parameters"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = {"Key": "sim2real", "Value": "macro-snippet-scope"}

# The macro replaces the node it was called in with a record of what it received.
_MACRO_SOURCE = '''
def handler(event, context):
    received = {
        "fragment": event.get("fragment"),
        "params": event.get("params"),
        "templateParameterValues": event.get("templateParameterValues"),
    }
    return {"requestId": event["requestId"], "status": "success",
            "fragment": {"Received": received}}
'''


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


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Fn::Transform macro gets only its sibling nodes as the fragment and its Parameters as
    params, a Ref among them resolved to the stack parameter's value; its answer replaces only
    those siblings.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-author.html
    """
    macro_name, cfn = _macro(ctx)

    shade = "shade-" + ctx.unique_name("v")[-8:]
    note = "note-" + ctx.unique_name("n")[-8:]
    consumer = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Shade": {"Type": "String"}},
        "Resources": {
            "Anchor": {
                "Type": "AWS::CloudFormation::WaitConditionHandle",
                "Metadata": {
                    "Note": note,
                    "Layers": ["inner", "outer"],
                    "Fn::Transform": {
                        "Name": macro_name,
                        "Parameters": {"Colour": {"Ref": "Shade"}, "Size": "small"},
                    },
                },
            },
            "Bystander": {
                "Type": "AWS::CloudFormation::WaitConditionHandle",
                "Metadata": {"Note": "outside-the-transform"},
            },
        },
    }
    stack_name = ctx.unique_name("sim2real-xsvc-macro-use-")
    created = cfn.create_change_set(
        StackName=stack_name, ChangeSetName="probe", ChangeSetType="CREATE",
        TemplateBody=json.dumps(consumer), Capabilities=["CAPABILITY_AUTO_EXPAND"],
        Parameters=[{"ParameterKey": "Shade", "ParameterValue": shade}], Tags=[_TAG],
    )
    ctx.on_cleanup(lambda sid=created["StackId"]: _delete_stack(ctx, cfn, sid))
    desc = _change_set_settles(ctx, cfn, created["Id"])
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"the change set over the macro ended {desc['Status']!r}: {desc.get('StatusReason')!r}"
    )

    processed = _as_dict(cfn.get_template(
        StackName=created["StackId"], ChangeSetName=created["Id"], TemplateStage="Processed"
    )["TemplateBody"])
    resources = processed["Resources"]
    metadata = resources["Anchor"].get("Metadata")
    assert isinstance(metadata, dict) and set(metadata) == {"Received"}, (
        f"the transformed node should hold only what the macro returned; it held {metadata!r}"
    )
    received = metadata["Received"]
    assert received["fragment"] == {"Note": note, "Layers": ["inner", "outer"]}, (
        f"the fragment should be the Fn::Transform's siblings alone; it was {received['fragment']!r}"
    )
    assert received["params"] == {"Colour": shade, "Size": "small"}, (
        f"params should be the Fn::Transform Parameters with the Ref resolved; they were "
        f"{received['params']!r}"
    )
    assert received["templateParameterValues"] == {"Shade": shade}, (
        f"templateParameterValues should hold the evaluated Shade; it was "
        f"{received['templateParameterValues']!r}"
    )
    assert resources["Bystander"].get("Metadata") == {"Note": "outside-the-transform"}, (
        f"a node outside the Fn::Transform changed: {resources['Bystander']!r}"
    )

    original = _as_dict(cfn.get_template(
        StackName=created["StackId"], ChangeSetName=created["Id"], TemplateStage="Original"
    )["TemplateBody"])
    kept = original["Resources"]["Anchor"]["Metadata"]
    assert "Fn::Transform" in kept and kept["Note"] == note, (
        f"the original template should keep the Fn::Transform call as written; it held {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
