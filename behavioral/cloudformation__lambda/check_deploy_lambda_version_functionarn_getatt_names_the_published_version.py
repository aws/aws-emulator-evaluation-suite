"""deploy-lambda-version-functionarn-getatt-names-the-published-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-version-functionarn-getatt-names-the-published-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]


def _template(fn_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Flavor": {"Type": "String"}},
        "Resources": {
            "BasicRole": {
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
            },
            "Worker": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["BasicRole", "Arn"]},
                    "Code": {"ZipFile": {"Fn::Sub": (
                        "def handler(event, context):\n    return {'flavor': '${Flavor}'}\n"
                    )}},
                },
            },
            "Snapshot": {
                "Type": "AWS::Lambda::Version",
                "Properties": {"FunctionName": {"Ref": "Worker"}},
            },
        },
        "Outputs": {
            "SnapshotArn": {"Value": {"Fn::GetAtt": ["Snapshot", "FunctionArn"]}},
            "SnapshotNumber": {"Value": {"Fn::GetAtt": ["Snapshot", "Version"]}},
            "SnapshotRef": {"Value": {"Ref": "Snapshot"}},
        },
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure except ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, reads: int = 2, interval_s: float = 3.0,
                    budget_s: float = 30.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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


def _await_stack(cf, stack: str, want: str, budget_s: float = 600.0) -> None:
    """Backoff poll until the stack has settled, then require it settled in ``want``."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        try:
            status = cf.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if want != "DELETE_COMPLETE" or exc.response["Error"]["Code"] != "ValidationError":
                raise
            return
        if not status.endswith("_IN_PROGRESS"):
            assert status == want, f"stack {stack!r} ended in {status!r}, expected {want!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack!r} still {status!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _tear_stack(cf, stack: str) -> None:
    cf.delete_stack(StackName=stack)
    _await_stack(cf, stack, "DELETE_COMPLETE")


def _outputs(cf, stack: str) -> dict:
    desc = cf.describe_stacks(StackName=stack)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}


def _flavor(lam, target: str) -> str:
    resp = lam.invoke(FunctionName=target, Payload=b"{}")
    body = resp["Payload"].read().decode()
    assert "FunctionError" not in resp, f"the handler behind {target!r} raised: {body!r}"
    return json.loads(body)["flavor"]


def _not_found(ctx, read) -> tuple[str, str]:
    """(code, message with the account masked) of the refused read; a success raises."""
    try:
        result = read()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "").replace(ctx.account, "<account>")
    raise AssertionError(f"the read was expected to be refused but returned {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Fn::GetAtt FunctionArn of a Lambda Version is the qualified ARN Lambda minted, and invoking
    it keeps running the published code after the function's own code changes.
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-verarn-fn-")
    stack = ctx.unique_name("sim2real-xsvc-verarn-")

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    cf.create_stack(
        StackName=stack, TemplateBody=_template(fn_name),
        Parameters=[{"ParameterKey": "Flavor", "ParameterValue": "saffron"}],
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _tear_stack(cf, stack)))
    _await_stack(cf, stack, "CREATE_COMPLETE")

    out = _outputs(cf, stack)
    expected_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:1"
    assert out["SnapshotArn"] == expected_arn, (
        f"GetAtt FunctionArn ({len(out['SnapshotArn'])} chars) is not the version-1 ARN of the function"
    )
    assert out["SnapshotNumber"] == "1", f"GetAtt Version gave {out['SnapshotNumber']!r}, expected '1'"
    assert out["SnapshotRef"] == out["SnapshotArn"], "Ref of the version must equal its FunctionArn"

    conf = lam.get_function_configuration(FunctionName=out["SnapshotArn"])
    assert (conf["Version"], conf["FunctionArn"]) == ("1", expected_arn), (
        f"Lambda resolves the ARN to version {conf['Version']!r}"
    )

    cf.update_stack(
        StackName=stack, UsePreviousTemplate=True, Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "Flavor", "ParameterValue": "juniper"}],
    )
    _await_stack(cf, stack, "UPDATE_COMPLETE")

    later = _outputs(cf, stack)
    assert later["SnapshotArn"] == expected_arn, (
        "a code change on the function must leave the version and its FunctionArn untouched"
    )
    assert _flavor(lam, later["SnapshotArn"]) == "saffron", "the version ARN must run the published code"
    assert _flavor(lam, fn_name) == "juniper", "the unqualified function must run the updated code"

    versions = {
        v["Version"]
        for page in lam.get_paginator("list_versions_by_function").paginate(FunctionName=fn_name)
        for v in page["Versions"]
    }
    assert versions == {"$LATEST", "1"}, f"the function lists versions {sorted(versions)!r}"

    _tear_stack(cf, stack)
    gone = _not_found(ctx, lambda: lam.get_function_configuration(FunctionName=expected_arn))
    want = f"Function not found: arn:aws:lambda:{ctx.region}:<account>:function:{fn_name}:1"
    assert gone == ("ResourceNotFoundException", want), (
        f"after the stack delete the version read gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
