"""deploy-lambda-function-architectures-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-function-architectures-outside-enum-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_SOURCE = (
    "import platform\n"
    "def handler(event, context):\n"
    "    return {'machine': platform.machine(), 'echo': event.get('word')}\n"
)


def _settle(cfn, stack_id, accept=_SETTLED, budget_s=420.0):
    """Status of ``stack_id`` once it reaches one in ``accept``; raises when the budget runs out."""
    give_up = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in accept:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _drop_stack(cfn, holder):
    """Delete the stack recorded in ``holder`` and wait for DELETE_COMPLETE; anything else raises."""
    stack_id = holder.get("id")
    if stack_id is None:
        return
    _settle(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 600.0)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _deploy(ctx, cfn, name, body):
    """CreateStack ``body`` as ``name`` with its delete registered first; returns the StackId."""
    holder = {}
    ctx.on_cleanup(lambda h=holder: _drop_stack(cfn, h))
    holder["id"] = cfn.create_stack(
        StackName=name, TemplateBody=json.dumps(body), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    return holder["id"]


def _schema_failures(cfn, stack_id):
    """(logical id, path, validation name, status, failure mode) of each VALIDATION_ERROR event."""
    rows, token = [], None
    while True:
        kw = {"StackName": stack_id, **({"NextToken": token} if token else {})}
        page = cfn.describe_events(**kw)
        rows += [
            (e.get("LogicalResourceId"), e.get("ValidationPath"), e.get("ValidationName"),
             e.get("ValidationStatus"), e.get("ValidationFailureMode"))
            for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"
        ]
        token = page.get("NextToken")
        if not token:
            return sorted(rows)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _template(fn_name, arch):
    """An execution role with no policies and a zip function declaring ``Architectures: [arch]``."""
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Probe": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Architectures": [arch], "Role": {"Fn::GetAtt": ["Runner", "Arn"]},
                "Code": {"ZipFile": _SOURCE}}},
        },
    }


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A function template naming architecture aarch64 fails schema validation and creates nothing;
    the same template with arm64 deploys and its handler runs on an aarch64 machine.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    bad_fn = ctx.unique_name("sim2real-xsvc-archbad-")
    bad_id = _deploy(ctx, cfn, ctx.unique_name("sim2real-xsvc-archbad-st-"),
                     _template(bad_fn, "aarch64"))
    status = _settle(cfn, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"invalid architecture stack ended {status!r}"
    failures = _schema_failures(cfn, bad_id)
    want = [("Probe", "/Resources/Probe/Properties/Architectures/0", "PROPERTY_VALIDATION",
             "FAILED", "FAIL")]
    assert failures == want, f"validation events {failures!r}, expected {want!r}"
    created = cfn.describe_stack_resources(StackName=bad_id)["StackResources"]
    assert created == [], f"a stack failing validation created resources: {created!r}"
    partition = bad_id.split(":")[1]
    bad_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}"
    got = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    assert got == ("ResourceNotFoundException", f"Function not found: {bad_arn}"), (
        f"GetFunction on the never-created function gave {got!r}")

    good_fn = ctx.unique_name("sim2real-xsvc-archok-")
    good_id = _deploy(ctx, cfn, ctx.unique_name("sim2real-xsvc-archok-st-"),
                      _template(good_fn, "arm64"))
    status = _settle(cfn, good_id)
    assert status == "CREATE_COMPLETE", f"arm64 control stack ended {status!r}"
    config = lam.get_function_configuration(FunctionName=good_fn)
    assert config["Architectures"] == ["arm64"], (
        f"control function Architectures {config['Architectures']!r}, expected ['arm64']")
    out = lam.invoke(FunctionName=good_fn, Payload=json.dumps({"word": good_fn[-6:]}))
    assert "FunctionError" not in out, f"control invoke failed: {out['Payload'].read()!r}"
    answer = json.loads(out["Payload"].read())
    assert answer == {"machine": "aarch64", "echo": good_fn[-6:]}, (
        f"arm64 handler answered {answer!r}, expected machine 'aarch64' and the echoed word")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
