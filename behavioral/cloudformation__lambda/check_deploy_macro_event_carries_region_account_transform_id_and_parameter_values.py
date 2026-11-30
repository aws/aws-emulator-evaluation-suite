"""deploy-macro-event-carries-region-account-transform-id-and-parameter-values."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-macro-event-carries-region-account-transform-id-and-parameter-values"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = {"Key": "sim2real", "Value": "macro-event-fields"}

# The macro copies what it was handed into one Output, so the processed template shows the event.
_MACRO_SOURCE = '''
import json


def handler(event, context):
    fragment = event["fragment"]
    seen = {
        "keys": sorted(event),
        "region": event.get("region"),
        "accountId": event.get("accountId"),
        "transformId": event.get("transformId"),
        "requestId": event.get("requestId"),
        "params": event.get("params"),
        "templateParameterValues": event.get("templateParameterValues"),
        "fragmentKeys": sorted(fragment),
    }
    fragment.setdefault("Outputs", {})["MacroSawEvent"] = {
        "Value": json.dumps(seen, sort_keys=True)
    }
    return {"requestId": event["requestId"], "status": "success", "fragment": fragment}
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
    """A macro's function is invoked with region, accountId, fragment, transformId, params,
    requestId and templateParameterValues, the last holding the evaluated parameter values.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-author.html
    """
    macro_name, cfn = _macro(ctx)

    shade = "shade-" + ctx.unique_name("v")[-8:]
    consumer = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Transform": [macro_name],
        "Parameters": {
            "Shade": {"Type": "String"},
            "Tone": {"Type": "String", "Default": "amber"},
        },
        "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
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
    outputs = processed.get("Outputs") or {}
    assert "MacroSawEvent" in outputs, (
        f"the processed template carries no output from the macro; outputs {sorted(outputs)!r}"
    )
    seen = json.loads(outputs["MacroSawEvent"]["Value"])

    documented = {"region", "accountId", "fragment", "transformId", "params", "requestId",
                  "templateParameterValues"}
    assert documented <= set(seen["keys"]), (
        f"the macro event lacks {sorted(documented - set(seen['keys']))!r}; it held {seen['keys']!r}"
    )
    assert seen["region"] == ctx.region, f"event region was {seen['region']!r}, not {ctx.region!r}"
    assert seen["accountId"] == ctx.account, (
        f"event accountId had {len(str(seen['accountId']))} characters and is not the caller's account"
    )
    assert seen["transformId"] == f"{ctx.account}::{macro_name}", (
        f"event transformId {seen['transformId']!r} is not '<account>::{macro_name}'"
    )
    request_id = seen["requestId"]
    assert isinstance(request_id, str) and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", request_id
    ), (
        f"event requestId is not a lowercase hyphenated UUID: {type(request_id).__name__} of "
        f"{len(str(request_id))} characters"
    )
    assert seen["templateParameterValues"] == {"Shade": shade, "Tone": "amber"}, (
        f"templateParameterValues was {seen['templateParameterValues']!r}; expected the passed "
        f"Shade and Tone's default"
    )
    assert seen["params"] == {}, (
        f"a Transform-section macro named without Parameters got params {seen['params']!r}"
    )
    assert "Transform" not in seen["fragmentKeys"] and "Resources" in seen["fragmentKeys"], (
        f"a Transform-section fragment should be the template less Transform; keys {seen['fragmentKeys']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
