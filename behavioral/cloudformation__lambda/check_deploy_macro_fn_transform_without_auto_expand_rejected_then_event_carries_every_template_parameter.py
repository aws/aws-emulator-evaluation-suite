"""deploy-macro-fn-transform-without-auto-expand-rejected-then-event-carries-every-template-parameter."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-macro-fn-transform-without-auto-expand-rejected-then-event-carries-every-template-parameter"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TERMINAL_CREATE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}

# The macro writes what its event carried into the environment map it was called inside.
_MACRO_CODE = """import json


def handler(event, context):
    out = dict(event["fragment"])
    out["TEMPLATE_PARAMS"] = json.dumps(event["templateParameterValues"], sort_keys=True)
    out["OWN_PARAMS"] = json.dumps(event["params"], sort_keys=True)
    return {"requestId": event["requestId"], "status": "success", "fragment": out}
"""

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


def _registration(macro: str, fn_name: str) -> str:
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
                    "Code": {"ZipFile": _MACRO_CODE},
                },
            },
            "Macro": {
                "Type": "AWS::CloudFormation::Macro",
                "Properties": {"Name": macro, "FunctionName": {"Fn::GetAtt": ["MacroFunction", "Arn"]}},
            },
        },
        "Outputs": {"RoleArn": {"Value": {"Fn::GetAtt": ["ExecRole", "Arn"]}}},
    })


def _consumer(macro: str, probe_name: str, beta_default: str, own: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "ExecRoleArn": {"Type": "String"},
            "Alpha": {"Type": "String"},
            "Beta": {"Type": "String", "Default": beta_default},
        },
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
                            "Fn::Transform": {"Name": macro, "Parameters": {"Own": own}},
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:deploy", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A stack calling a Lambda-backed macro through Fn::Transform is refused without
    CAPABILITY_AUTO_EXPAND and creates nothing; with it, the macro's templateParameterValues holds
    every template parameter, supplied or defaulted, and params only its own call's Parameters.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-author.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    macro = ctx.unique_name("sim2realparams")
    macro_fn = ctx.unique_name("sim2real-xsvc-paramsfn-")
    probe_fn = ctx.unique_name("sim2real-xsvc-paramsprobe-")
    alpha, beta_default, own = ctx.unique_name("a"), ctx.unique_name("b"), ctx.unique_name("o")
    for fn_name in (macro_fn, probe_fn):
        ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))

    reg_id = _create_stack(ctx, cfn, ctx.unique_name("sim2real-xsvc-paramsreg-"),
                           _registration(macro, macro_fn), ["CAPABILITY_IAM"])
    role_arn = {
        o["OutputKey"]: o["OutputValue"]
        for o in cfn.describe_stacks(StackName=reg_id)["Stacks"][0]["Outputs"]
    }["RoleArn"]

    use_name = ctx.unique_name("sim2real-xsvc-paramsuse-")
    body = _consumer(macro, probe_fn, beta_default, own)
    supplied = {"ExecRoleArn": role_arn, "Alpha": alpha}
    refused = _error(lambda: cfn.create_stack(
        StackName=use_name,
        TemplateBody=body,
        Capabilities=[],
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in supplied.items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert refused == ("InsufficientCapabilitiesException",
                       "Requires capabilities : [CAPABILITY_AUTO_EXPAND]"), (
        f"creating the stack without CAPABILITY_AUTO_EXPAND gave {refused!r}"
    )
    absent = _error(lambda: cfn.describe_stacks(StackName=use_name))
    assert absent == ("ValidationError", f"Stack with id {use_name} does not exist"), (
        f"the refused stack read back as {absent!r}"
    )
    no_fn = _error(lambda: lam.get_function_configuration(FunctionName=probe_fn))
    assert no_fn == ("ResourceNotFoundException",
                     f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{probe_fn}"), (
        f"the refused stack's function read back as {no_fn!r}"
    )

    _create_stack(ctx, cfn, use_name, body, ["CAPABILITY_AUTO_EXPAND"], supplied)

    env = lam.get_function_configuration(FunctionName=probe_fn)["Environment"]["Variables"]
    assert set(env) == {"KEPT", "TEMPLATE_PARAMS", "OWN_PARAMS"} and env["KEPT"] == "unchanged", (
        f"function environment was {env!r}"
    )
    template_params = json.loads(env["TEMPLATE_PARAMS"])
    expected = {"Alpha": alpha, "Beta": beta_default, "ExecRoleArn": role_arn}
    assert template_params == expected, (
        f"templateParameterValues was {template_params!r}, expected {expected!r}"
    )
    own_params = json.loads(env["OWN_PARAMS"])
    assert own_params == {"Own": own}, f"params was {own_params!r}, expected {{'Own': {own!r}}}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
