"""deploy-lambda-permission-invokedviafunctionurl-change-replaces-statement-direct-invoke-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-permission-invokedviafunctionurl-change-replaces-statement-direct-invoke-denied"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SOURCE = "def handler(event, context):\n    return {'reply': 'granted'}\n"


def _template(fn_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "CallerArn": {"Type": "String"},
            "UrlOnly": {"Type": "String", "AllowedValues": ["yes", "no"]},
        },
        "Conditions": {"IsUrlOnly": {"Fn::Equals": [{"Ref": "UrlOnly"}, "yes"]}},
        "Resources": {
            "RunRole": {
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
            "Target": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["RunRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                },
            },
            "CallerGrant": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "FunctionName": {"Ref": "Target"},
                    "Action": "lambda:InvokeFunction",
                    "Principal": {"Ref": "CallerArn"},
                    "InvokedViaFunctionUrl": {"Fn::If": ["IsUrlOnly", True, False]},
                },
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


def _poll_stack(cf, stack: str, want: str, budget_s: float = 600.0) -> None:
    """Poll with backoff until the stack is no longer in progress, then require ``want``."""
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
            assert status == want, f"stack {stack!r} settled in {status!r}, expected {want!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack!r} still {status!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _remove_stack(cf, stack: str) -> None:
    cf.delete_stack(StackName=stack)
    _poll_stack(cf, stack, "DELETE_COMPLETE")


def _change_rows(cf, stack: str, name: str) -> dict:
    """The computed change set's resource changes keyed by logical id."""
    pause = 1.0
    for _ in range(25):
        desc = cf.describe_change_set(StackName=stack, ChangeSetName=name)
        if desc["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"change set {name!r} ended {desc['Status']!r}: {desc.get('StatusReason')!r}"
    )
    return {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"] for c in desc["Changes"]}


def _statements(lam, fn: str) -> list:
    return json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]


def _assumed_creds(sts, role_arn: str, session: str) -> dict:
    """Credentials for ``role_arn``, retrying while a just-created trust policy propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable")


def _invoke_reply(lam, fn: str) -> str:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = resp["Payload"].read().decode()
    assert "FunctionError" not in resp, f"the handler raised: {body!r}"
    return json.loads(body)["reply"]


def _invoke_admitted(lam, fn: str) -> str:
    """Invoke, retrying while a just-granted principal is still being refused."""
    pause = 1.0
    for attempt in range(10):
        try:
            return _invoke_reply(lam, fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable")


def _not_found(ctx, read) -> tuple[str, str]:
    """(code, message with the account masked) of the refused read; a success raises."""
    try:
        result = read()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "").replace(ctx.account, "<account>")
    raise AssertionError(f"the read was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:deploy", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Flipping a Permission's InvokedViaFunctionUrl replaces its policy statement, and the
    replacement confines the grant to function URL calls, so a direct Invoke is then denied.
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    logs = ctx.client("logs")

    caller_name = ctx.unique_name("sim2real-xsvc-urlperm-caller-")
    fn_name = ctx.unique_name("sim2real-xsvc-urlperm-fn-")
    stack = ctx.unique_name("sim2real-xsvc-urlperm-")
    session = "grant-probe"

    caller_arn = iam.create_role(
        RoleName=caller_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=caller_name), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    params = [{"ParameterKey": "CallerArn", "ParameterValue": caller_arn},
              {"ParameterKey": "UrlOnly", "ParameterValue": "no"}]
    cf.create_stack(StackName=stack, TemplateBody=_template(fn_name), Parameters=params,
                    Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _remove_stack(cf, stack)))
    _poll_stack(cf, stack, "CREATE_COMPLETE")

    first_sid = cf.describe_stack_resource(
        StackName=stack, LogicalResourceId="CallerGrant"
    )["StackResourceDetail"]["PhysicalResourceId"]
    before = _statements(lam, fn_name)
    assert [s["Sid"] for s in before] == [first_sid], (
        f"the function policy holds {len(before)} statement(s), expected only the stack's grant"
    )

    # The caller role carries no identity policy: only the function's policy can admit it.
    caller_lam = ctx.client("lambda", creds=_assumed_creds(sts, caller_arn, session))
    assert _invoke_admitted(caller_lam, fn_name) == "granted", (
        "the unrestricted grant must let the caller role invoke the function directly"
    )

    change_set = "url-only"
    cf.create_change_set(
        StackName=stack, ChangeSetName=change_set, ChangeSetType="UPDATE",
        UsePreviousTemplate=True, Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "CallerArn", "UsePreviousValue": True},
                    {"ParameterKey": "UrlOnly", "ParameterValue": "yes"}],
    )
    rows = _change_rows(cf, stack, change_set)
    assert sorted(rows) == ["CallerGrant"], f"the change set touches {sorted(rows)!r}, expected the grant"
    grant = rows["CallerGrant"]
    assert (grant["Action"], grant.get("Replacement")) == ("Modify", "True"), (
        f"changing InvokedViaFunctionUrl must replace the permission, got {grant['Action']!r} "
        f"replacement {grant.get('Replacement')!r}"
    )
    recreate = {(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                for d in grant.get("Details", []) if d["Target"].get("Attribute") == "Properties"}
    assert ("InvokedViaFunctionUrl", "Always") in recreate, (
        f"InvokedViaFunctionUrl must always force recreation, the details were {sorted(recreate)!r}"
    )

    cf.execute_change_set(StackName=stack, ChangeSetName=change_set)
    _poll_stack(cf, stack, "UPDATE_COMPLETE")

    second_sid = cf.describe_stack_resource(
        StackName=stack, LogicalResourceId="CallerGrant"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert second_sid != first_sid, "the permission must have a new statement id after replacement"
    after = _statements(lam, fn_name)
    assert [s["Sid"] for s in after] == [second_sid], (
        f"after replacement the policy holds {len(after)} statement(s); the old one must be gone"
    )
    condition = after[0].get("Condition")
    assert condition == {"Bool": {"lambda:InvokedViaFunctionUrl": "true"}}, (
        f"the replacement statement carries condition {condition!r}"
    )

    want = (
        f"User: arn:aws:sts::<account>:assumed-role/<caller>/{session} is not authorized to "
        f"perform: lambda:InvokeFunction on resource: arn:aws:lambda:{ctx.region}:<account>:"
        f"function:{fn_name} because no identity-based policy allows the lambda:InvokeFunction action"
    )
    got = None
    pause = 1.0
    # A resource policy change reaches every invoke front end shortly after it is stored.
    for _ in range(10):
        try:
            reply = _invoke_reply(caller_lam, fn_name)
        except ClientError as exc:
            err = exc.response["Error"]
            got = (err["Code"], err.get("Message", "").replace(ctx.account, "<account>")
                   .replace(caller_name, "<caller>"))
            break
        got = ("no error", reply)
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    assert got == ("AccessDeniedException", want), f"a direct invoke by the caller gave {got!r}"

    assert _invoke_reply(lam, fn_name) == "granted", (
        "the function itself must still run for a principal its identity policy admits"
    )

    _remove_stack(cf, stack)
    gone = _not_found(ctx, lambda: lam.get_function(FunctionName=fn_name))
    want = f"Function not found: arn:aws:lambda:{ctx.region}:<account>:function:{fn_name}"
    assert gone == ("ResourceNotFoundException", want), (
        f"after the stack delete the function read gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
