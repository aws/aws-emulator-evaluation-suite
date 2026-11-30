"""deploy-inline-zipfile-is-write-only-so-out-of-band-code-stays-in-sync."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-inline-zipfile-is-write-only-so-out-of-band-code-stays-in-sync"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STACK_WAIT_S = 360.0
_LABEL = [{"Key": "sim2real", "Value": CHECK}]

_SOURCE = (
    "def handler(event, context):\n"
    "    return {{'origin': '{origin}', 'marker': event.get('marker')}}\n"
)


def _stack_body(fn_name: str) -> str:
    role = {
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
            "Tags": _LABEL,
        },
    }
    fn = {
        "Type": "AWS::Lambda::Function",
        "Properties": {
            "FunctionName": fn_name,
            "Runtime": "python3.13",
            "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
            "Code": {"ZipFile": _SOURCE.format(origin="template")},
            "MemorySize": 128,
            "Timeout": 10,
            "Tags": _LABEL,
        },
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"ExecRole": role, "Handler": fn},
    })


def _zip_of(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _wait_stack(cfn, stack_id: str) -> dict:
    deadline = time.monotonic() + _STACK_WAIT_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_STACK_WAIT_S}s")
        time.sleep(3)


def _drop_stack(cfn, ref: dict) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    stack_id = ref.get("id")
    if not stack_id:
        return
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _wait_stack(cfn, stack_id)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final['StackStatus']!r}: {final.get('StackStatusReason')!r}")


def _invoke(lam, fn_name: str, marker: str) -> dict:
    out = lam.invoke(FunctionName=fn_name, Payload=json.dumps({"marker": marker}).encode())
    body = out["Payload"].read().decode()
    assert "FunctionError" not in out, f"invoke reported {out.get('FunctionError')!r}: {body!r}"
    return json.loads(body)


def _drift(cfn, stack_id: str) -> dict:
    return cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Handler")[
        "StackResourceDrift"
    ]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Inline Code.ZipFile is write-only: drift detection neither reads it back nor flags an
    out-of-band code replacement, while invoke proves the replacement is what now runs.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-zipwo-")
    stack_name = ctx.unique_name("sim2real-xsvc-zipwostk-")
    ref: dict = {}

    ctx.on_cleanup(lambda: _drop_stack(cfn, ref))
    ref["id"] = cfn.create_stack(
        StackName=stack_name, TemplateBody=_stack_body(fn_name),
        Capabilities=["CAPABILITY_IAM"], Tags=_LABEL,
    )["StackId"]
    stack = _wait_stack(cfn, ref["id"])
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
    )

    physical = cfn.describe_stack_resource(StackName=ref["id"], LogicalResourceId="Handler")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    assert physical == fn_name, f"Handler's physical id is {physical!r}, expected the FunctionName {fn_name!r}"

    marker = ctx.unique_name("m-")
    first = _invoke(lam, fn_name, marker)
    assert first == {"origin": "template", "marker": marker}, f"the inline source returned {first!r}"

    code = lam.get_function(FunctionName=fn_name)["Code"]
    assert code.get("RepositoryType") == "S3" and "ZipFile" not in code, (
        f"GetFunction's Code block should locate a package, not echo source: keys {sorted(code)!r}"
    )

    before = _drift(cfn, ref["id"])
    assert before["StackResourceDriftStatus"] == "IN_SYNC", f"fresh stack drift: {before['StackResourceDriftStatus']!r}"
    for side in ("ExpectedProperties", "ActualProperties"):
        props = json.loads(before[side])
        # Write-only members are stripped, leaving the Code block present but empty.
        assert props.get("Code", "absent") == {}, f"{side} Code block is {props.get('Code', 'absent')!r}, expected {{}}"
        assert props.get("FunctionName") == fn_name, f"{side} FunctionName is {props.get('FunctionName')!r}"

    sha_before = lam.get_function_configuration(FunctionName=fn_name)["CodeSha256"]
    lam.update_function_code(FunctionName=fn_name, ZipFile=_zip_of(_SOURCE.format(origin="direct")))
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    sha_after = lam.get_function_configuration(FunctionName=fn_name)["CodeSha256"]
    assert sha_after != sha_before, "the direct code update left CodeSha256 unchanged"
    second = _invoke(lam, fn_name, marker)
    assert second == {"origin": "direct", "marker": marker}, f"after the direct update invoke returned {second!r}"

    after = _drift(cfn, ref["id"])
    assert after["StackResourceDriftStatus"] == "IN_SYNC", (
        f"a code change on a write-only property was reported as {after['StackResourceDriftStatus']!r} "
        f"with differences {after.get('PropertyDifferences')!r}"
    )
    actual_code = json.loads(after["ActualProperties"]).get("Code", "absent")
    assert actual_code == {}, f"after the direct update ActualProperties Code is {actual_code!r}, expected {{}}"

    cfn.delete_stack(StackName=ref["id"])
    gone = _wait_stack(cfn, ref["id"])
    assert gone["StackStatus"] == "DELETE_COMPLETE", f"stack delete ended {gone['StackStatus']!r}"
    got = _refusal(lambda: lam.get_function(FunctionName=fn_name))
    want = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}",
    )
    assert got == want, f"after the stack delete GetFunction answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
