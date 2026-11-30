"""deploy-lambda-version-codesha256-change-publishes-replacement-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-version-codesha256-change-publishes-replacement-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]


def _template(fn_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Word": {"Type": "String"}, "Digest": {"Type": "String", "Default": ""}},
        "Conditions": {"Pinned": {"Fn::Not": [{"Fn::Equals": [{"Ref": "Digest"}, ""]}]}},
        "Resources": {
            "ExecRole": {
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
            "Speaker": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": {"Fn::Sub": (
                        "def handler(event, context):\n    return {'word': '${Word}'}\n"
                    )}},
                },
            },
            "Release": {
                "Type": "AWS::Lambda::Version",
                "Condition": "Pinned",
                "Properties": {"FunctionName": {"Ref": "Speaker"}, "CodeSha256": {"Ref": "Digest"}},
            },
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


def _settle(cf, stack: str, want: str, budget_s: float = 600.0) -> None:
    """Wait, backing off, for the stack to stop progressing, and require ``want``."""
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
            assert status == want, f"stack {stack!r} came to rest in {status!r}, expected {want!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack!r} still {status!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _destroy(cf, stack: str) -> None:
    cf.delete_stack(StackName=stack)
    _settle(cf, stack, "DELETE_COMPLETE")


def _update(cf, stack: str, word: str, digest: str) -> None:
    cf.update_stack(
        StackName=stack, UsePreviousTemplate=True, Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "Word", "ParameterValue": word},
                    {"ParameterKey": "Digest", "ParameterValue": digest}],
    )
    _settle(cf, stack, "UPDATE_COMPLETE")


def _release_arn(cf, stack: str) -> str:
    return cf.describe_stack_resource(
        StackName=stack, LogicalResourceId="Release"
    )["StackResourceDetail"]["PhysicalResourceId"]


def _word(lam, target: str) -> str:
    resp = lam.invoke(FunctionName=target, Payload=b"{}")
    body = resp["Payload"].read().decode()
    assert "FunctionError" not in resp, f"the handler raised: {body!r}"
    return json.loads(body)["word"]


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
    """A new CodeSha256 on a Lambda Version replaces it: CloudFormation publishes the next version
    of the current code and removes the version it replaced.
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-shaver-fn-")
    stack = ctx.unique_name("sim2real-xsvc-shaver-")
    prefix = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    cf.create_stack(
        StackName=stack, TemplateBody=_template(fn_name),
        Parameters=[{"ParameterKey": "Word", "ParameterValue": "north"}],
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _destroy(cf, stack)))
    _settle(cf, stack, "CREATE_COMPLETE")

    north_sha = lam.get_function_configuration(FunctionName=fn_name)["CodeSha256"]
    _update(cf, stack, "north", north_sha)
    first = _release_arn(cf, stack)
    assert first == f"{prefix}:1", "pinning the live digest must publish version 1"

    _update(cf, stack, "south", north_sha)
    south_sha = lam.get_function_configuration(FunctionName=fn_name)["CodeSha256"]
    assert south_sha != north_sha, "new handler source must produce a new code digest"
    assert _release_arn(cf, stack) == first, "a code change alone must not replace the version"

    change_set = "digest-bump"
    cf.create_change_set(
        StackName=stack, ChangeSetName=change_set, ChangeSetType="UPDATE",
        UsePreviousTemplate=True, Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "Word", "UsePreviousValue": True},
                    {"ParameterKey": "Digest", "ParameterValue": south_sha}],
    )
    pause = 1.0
    for _ in range(25):
        desc = cf.describe_change_set(StackName=stack, ChangeSetName=change_set)
        if desc["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    assert desc["Status"] == "CREATE_COMPLETE", f"the change set ended {desc['Status']!r}"
    rows = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"] for c in desc["Changes"]}
    assert sorted(rows) == ["Release"], f"only the version may change, the change set lists {sorted(rows)!r}"
    release = rows["Release"]
    assert (release["Action"], release.get("Replacement")) == ("Modify", "True"), (
        f"a CodeSha256 change must replace the version, got {release['Action']!r} "
        f"replacement {release.get('Replacement')!r}"
    )
    recreate = {(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                for d in release.get("Details", []) if d["Target"].get("Attribute") == "Properties"}
    assert ("CodeSha256", "Always") in recreate, f"CodeSha256 must always recreate: {sorted(recreate)!r}"

    cf.execute_change_set(StackName=stack, ChangeSetName=change_set)
    _settle(cf, stack, "UPDATE_COMPLETE")

    second = _release_arn(cf, stack)
    assert second == f"{prefix}:2", "the replacement must be the function's next version, 2"
    published = lam.get_function_configuration(FunctionName=second)
    assert published["CodeSha256"] == south_sha, "version 2 must hold exactly the pinned digest"
    assert _word(lam, second) == "south", "version 2 must run the current code"

    masked = f"arn:aws:lambda:{ctx.region}:<account>:function:{fn_name}"
    old = _not_found(ctx, lambda: lam.get_function_configuration(FunctionName=first))
    assert old == ("ResourceNotFoundException", f"Function not found: {masked}:1"), (
        f"the replaced version 1 read gave {old!r}"
    )

    _destroy(cf, stack)
    gone = _not_found(ctx, lambda: lam.get_function(FunctionName=fn_name))
    assert gone == ("ResourceNotFoundException", f"Function not found: {masked}"), (
        f"after the stack delete the function read gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
