"""deploy-macro-fn-transform-string-list-and-map-fragments-configure-the-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-macro-fn-transform-string-list-and-map-fragments-configure-the-function"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = {"Key": "sim2real", "Value": "macro-fragment-shapes"}
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

# The macro answers each Fn::Transform with the shape its Shape parameter names: a string that
# records the fragment it was handed, a one-element list, or the sibling map upper-cased plus keys
# naming the siblings and the region CloudFormation reported.
_MACRO_SOURCE = """
import json


def handler(event, context):
    params = event["params"]
    fragment = event["fragment"]
    shape = params["Shape"]
    if shape == "string":
        out = "fragment=" + json.dumps(fragment, sort_keys=True)
    elif shape == "list":
        out = [params["Item"]]
    else:
        out = {key: str(value).upper() for key, value in fragment.items()}
        out["SIBLINGS"] = ",".join(sorted(fragment))
        out["MACRO_REGION"] = event["region"]
    return {"requestId": event["requestId"], "status": "success", "fragment": out}
"""

_TARGET_SOURCE = (
    "import os\n"
    "import platform\n"
    "\n"
    "def handler(event, context):\n"
    "    return {'greeting': os.environ.get('GREETING'), 'machine': platform.machine()}\n"
)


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


def _transform(macro: str, **params: str) -> dict:
    return {"Fn::Transform": {"Name": macro, "Parameters": params}}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A macro's Fn::Transform answer may be a string, a list or a map, and each replaces its node:
    the deployed function carries the macro's description, architecture and variables, and runs so.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-author.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/macros-example.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-mfrag-")
    macro_fn = ctx.unique_name("sim2real-xsvc-mfrag-macro-")
    target_fn = ctx.unique_name("sim2real-xsvc-mfrag-target-")
    macro = ctx.unique_name("sim2real-xsvc-shape-")
    def_stack = ctx.unique_name("sim2real-xsvc-mfrag-def-")
    use_stack = ctx.unique_name("sim2real-xsvc-mfrag-use-")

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

    cfn.create_stack(
        StackName=def_stack, Tags=[_TAG],
        TemplateBody=json.dumps({"Resources": {"Shape": {
            "Type": "AWS::CloudFormation::Macro",
            "Properties": {"Name": macro, "FunctionName": macro_arn},
        }}}),
    )
    ctx.on_cleanup(lambda: _delete_stack(cfn, def_stack))
    status = _wait_stack(cfn, def_stack, _budget(ctx, 240.0))["StackStatus"]
    assert status == "CREATE_COMPLETE", f"macro definition stack ended {status!r}"

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{target_fn}"))
    consumer = {
        "Resources": {"Target": {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "FunctionName": target_fn,
                "Runtime": "python3.12",
                "Handler": "index.handler",
                "Role": role_arn,
                "Code": {"ZipFile": _TARGET_SOURCE},
                "Description": _transform(macro, Shape="string"),
                "Architectures": _transform(macro, Shape="list", Item="arm64"),
                "Environment": {"Variables": {
                    **_transform(macro, Shape="map"),
                    "GREETING": "hello",
                }},
                "Tags": [_TAG],
            },
        }},
    }
    cfn.create_stack(
        StackName=use_stack, TemplateBody=json.dumps(consumer),
        Capabilities=["CAPABILITY_AUTO_EXPAND"], Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: _delete_stack(cfn, use_stack))
    status = _wait_stack(cfn, use_stack, _budget(ctx, 300.0))["StackStatus"]
    assert status == "CREATE_COMPLETE", f"consumer stack ended {status!r}"

    physical = cfn.describe_stack_resource(
        StackName=use_stack, LogicalResourceId="Target",
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == target_fn, f"the stack's function is {physical!r}, expected {target_fn!r}"

    config = lam.get_function_configuration(FunctionName=target_fn)
    # A node holding only Fn::Transform has no siblings, so the macro is handed an empty map.
    assert config.get("Description") == "fragment={}", (
        f"the string answer did not become the description: {config.get('Description')!r}"
    )
    assert config.get("Architectures") == ["arm64"], (
        f"the list answer did not become the architectures: {config.get('Architectures')!r}"
    )
    variables = config.get("Environment", {}).get("Variables")
    expected = {"GREETING": "HELLO", "SIBLINGS": "GREETING", "MACRO_REGION": ctx.region}
    assert variables == expected, f"the map answer gave variables {variables!r}, expected {expected!r}"

    lam.get_waiter("function_active_v2").wait(
        FunctionName=target_fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    resp = lam.invoke(FunctionName=target_fn, Payload=b"{}")
    assert "FunctionError" not in resp, f"the deployed function failed: {resp['Payload'].read()!r}"
    body = json.loads(resp["Payload"].read())
    assert body == {"greeting": "HELLO", "machine": "aarch64"}, (
        f"the function did not run on the macro's architecture with its variables: {body!r}"
    )

    processed = cfn.get_template(StackName=use_stack, TemplateStage="Processed")["TemplateBody"]
    if isinstance(processed, str):
        processed = json.loads(processed)
    props = processed["Resources"]["Target"]["Properties"]
    assert "Fn::Transform" not in json.dumps(props), (
        f"the processed template still holds a Fn::Transform: {props!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
