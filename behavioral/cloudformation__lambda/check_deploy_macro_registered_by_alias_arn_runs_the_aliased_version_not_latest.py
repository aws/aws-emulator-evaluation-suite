"""deploy-macro-registered-by-alias-arn-runs-the-aliased-version-not-latest."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-macro-registered-by-alias-arn-runs-the-aliased-version-not-latest"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TERMINAL_CREATE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}

# The macro stamps which code answered into the environment map it was called inside; the
# published version and the later $LATEST differ only in that stamp.
_MACRO_TEMPLATE = """CODE = "{stamp}"


def handler(event, context):
    out = dict(event["fragment"])
    out["ANSWERED_BY"] = CODE
    return {{"requestId": event["requestId"], "status": "success", "fragment": out}}
"""


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()

_PROBE_CODE = "def handler(event, context):\n    return None\n"


def _role() -> dict:
    # No permissions: the functions call nothing and write no logs.
    return {
        "Type": "AWS::IAM::Role",
        "Properties": {
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }],
            },
        },
    }


def _registration(macro: str, fn_name: str, stamp: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": _role(),
            "MacroFunction": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Timeout": 30,
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _MACRO_TEMPLATE.format(stamp=stamp)},
                },
            },
            "MacroVersion": {
                "Type": "AWS::Lambda::Version",
                "Properties": {"FunctionName": {"Ref": "MacroFunction"}},
            },
            "MacroAlias": {
                "Type": "AWS::Lambda::Alias",
                "Properties": {
                    "Name": "live",
                    "FunctionName": {"Ref": "MacroFunction"},
                    "FunctionVersion": {"Fn::GetAtt": ["MacroVersion", "Version"]},
                },
            },
            # Ref on an alias is its ARN.
            "Macro": {
                "Type": "AWS::CloudFormation::Macro",
                "Properties": {"Name": macro, "FunctionName": {"Ref": "MacroAlias"}},
            },
        },
        "Outputs": {"RoleArn": {"Value": {"Fn::GetAtt": ["ExecRole", "Arn"]}}},
    })


def _consumer(macro: str, probe_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"ExecRoleArn": {"Type": "String"}},
        "Resources": {
            "Probe": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": probe_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Ref": "ExecRoleArn"},
                    "Code": {"ZipFile": _PROBE_CODE},
                    "Environment": {
                        "Variables": {
                            "KEPT": "unchanged",
                            "Fn::Transform": {"Name": macro},
                        },
                    },
                },
            },
        },
    })


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _wait_status(ctx, cfn, stack_id: str, terminal: set[str]) -> str:
    """Poll the stack until it reaches one of ``terminal``, bounded by the check's time left."""
    left = ctx.time_left()
    budget_s = max(60.0, (left if left is not None else 900.0) - 30.0)
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _failure_reasons(cfn, stack_id: str) -> list[str]:
    events = cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
    return [f"{e['LogicalResourceId']}: {e.get('ResourceStatusReason')}" for e in events
            if e["ResourceStatus"].endswith("FAILED")][:5]


def _delete_stack(ctx, cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _wait_status(ctx, cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}: {_failure_reasons(cfn, stack_id)!r}")


def _wait_updated(ctx, lam, name: str) -> None:
    """Poll until the function's last code update is Successful, bounded by the time left."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(180.0, (left if left is not None else 180.0) - 60.0))
    while True:
        status = lam.get_function_configuration(FunctionName=name)["LastUpdateStatus"]
        if status == "Successful":
            return
        if status == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"code update of the macro function ended {status!r}")
        time.sleep(1)


def _create_stack(ctx, cfn, name: str, body: str, capabilities: list[str],
                  parameters: dict[str, str] | None = None) -> str:
    stack_id = cfn.create_stack(
        StackName=name,
        TemplateBody=body,
        Capabilities=capabilities,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in (parameters or {}).items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(ctx, cfn, sid))
    status = _wait_status(ctx, cfn, stack_id, _TERMINAL_CREATE)
    assert status == "CREATE_COMPLETE", (
        f"stack {name} ended {status!r}, expected CREATE_COMPLETE: {_failure_reasons(cfn, stack_id)!r}"
    )
    return stack_id


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api", "plane:data")
def run(ctx) -> None:
    """A macro's FunctionName is the ARN CloudFormation invokes: registered by an alias ARN, the
    transform runs the aliased version even after $LATEST holds different code.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-author.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudformation-macro.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    macro = ctx.unique_name("sim2realalias")
    macro_fn = ctx.unique_name("sim2real-xsvc-aliasfn-")
    probe_fn = ctx.unique_name("sim2real-xsvc-aliasprobe-")
    published, draft = ctx.unique_name("pub"), ctx.unique_name("draft")
    for fn_name in (macro_fn, probe_fn):
        ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))

    reg_id = _create_stack(ctx, cfn, ctx.unique_name("sim2real-xsvc-aliasreg-"),
                           _registration(macro, macro_fn, published), ["CAPABILITY_IAM"])
    role_arn = {
        o["OutputKey"]: o["OutputValue"]
        for o in cfn.describe_stacks(StackName=reg_id)["Stacks"][0]["Outputs"]
    }["RoleArn"]

    lam.update_function_code(FunctionName=macro_fn, ZipFile=_zip(_MACRO_TEMPLATE.format(stamp=draft)))
    _wait_updated(ctx, lam, macro_fn)
    sample = json.dumps({"requestId": "r", "fragment": {}}).encode()
    for qualifier, stamp in (("$LATEST", draft), ("live", published)):
        resp = lam.invoke(FunctionName=macro_fn, Qualifier=qualifier, Payload=sample)
        body = json.loads(resp["Payload"].read())
        assert body["fragment"] == {"ANSWERED_BY": stamp}, (
            f"invoking {qualifier} returned {body!r}, expected the stamp {stamp!r}"
        )

    _create_stack(ctx, cfn, ctx.unique_name("sim2real-xsvc-aliasuse-"),
                  _consumer(macro, probe_fn), ["CAPABILITY_AUTO_EXPAND"],
                  {"ExecRoleArn": role_arn})

    env = lam.get_function_configuration(FunctionName=probe_fn)["Environment"]["Variables"]
    expected = {"KEPT": "unchanged", "ANSWERED_BY": published}
    assert env == expected, (
        f"function environment was {env!r}, expected {expected!r}: the transform must run the "
        f"aliased version, not $LATEST (stamp {draft!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
