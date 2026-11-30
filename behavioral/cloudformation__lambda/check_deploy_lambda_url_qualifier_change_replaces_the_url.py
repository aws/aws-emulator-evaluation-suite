"""deploy-lambda-url-qualifier-change-replaces-the-url."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-url-qualifier-change-replaces-the-url"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_BUDGET_S = 480.0
_CODE = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'alias'}\n"
_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _template() -> str:
    """One published version behind two aliases, and a URL on the alias the UrlAlias parameter names."""
    alias = lambda name: {  # noqa: E731
        "Type": "AWS::Lambda::Alias",
        "Properties": {"FunctionName": {"Ref": "Fn"}, "Name": name,
                       "FunctionVersion": {"Fn::GetAtt": ["Published", "Version"]}},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "FunctionName": {"Type": "String"},
            "UrlAlias": {"Type": "String", "AllowedValues": ["blue", "green"]},
            "PreflightAge": {"Type": "Number"},
        },
        "Resources": {
            "RunRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                    "Tags": _LABEL,
                },
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": {"Ref": "FunctionName"},
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["RunRole", "Arn"]},
                    "Code": {"ZipFile": _CODE},
                    "Tags": _LABEL,
                },
            },
            "Published": {"Type": "AWS::Lambda::Version", "Properties": {"FunctionName": {"Ref": "Fn"}}},
            "Blue": alias("blue"),
            "Green": alias("green"),
            "AliasUrl": {
                "Type": "AWS::Lambda::Url",
                "DependsOn": ["Blue", "Green"],
                "Properties": {
                    "TargetFunctionArn": {"Fn::GetAtt": ["Fn", "Arn"]},
                    "Qualifier": {"Ref": "UrlAlias"},
                    "AuthType": "AWS_IAM",
                    "Cors": {"AllowOrigins": ["https://example.com"],
                             "MaxAge": {"Ref": "PreflightAge"}},
                },
            },
        },
    })


def _params(fn: str, alias: str, age: int) -> list:
    return [{"ParameterKey": "FunctionName", "ParameterValue": fn},
            {"ParameterKey": "UrlAlias", "ParameterValue": alias},
            {"ParameterKey": "PreflightAge", "ParameterValue": str(age)}]


def _wait_for(read, done, what: str, budget_s: float = _BUDGET_S):
    """Poll read() every 3 s until done(value); raise naming the last value past budget_s."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(3)


def _phase(cfn, stack: str) -> str:
    """The stack's status, or GONE when CloudFormation no longer knows the name."""
    try:
        return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"].get("Message") == f"Stack with id {stack} does not exist":
            return "GONE"
        raise


def _settled(cfn, stack: str) -> str:
    return _wait_for(lambda: _phase(cfn, stack), lambda s: not s.endswith("_IN_PROGRESS"),
                     f"stack {stack} settled")


def _destroy(cfn, stack: str) -> None:
    """Delete the stack once it is idle and wait until it is gone; DELETE_FAILED raises."""
    if _settled(cfn, stack) in ("GONE", "DELETE_COMPLETE"):
        return
    cfn.delete_stack(StackName=stack)
    end = _wait_for(lambda: _phase(cfn, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                    f"stack {stack} deleted")
    if end != "GONE":
        raise AssertionError(f"stack {stack} ended {end} instead of being deleted")


def _plan_update(ctx, cfn, stack: str, params: list) -> tuple:
    """An UPDATE change set for ``params``; returns its name and the AliasUrl resource change."""
    name = ctx.unique_name("sim2real-xsvc-qcs-")
    cfn.create_change_set(StackName=stack, ChangeSetName=name, ChangeSetType="UPDATE",
                          TemplateBody=_template(), Parameters=params,
                          Capabilities=["CAPABILITY_IAM"])
    desc = _wait_for(lambda: cfn.describe_change_set(StackName=stack, ChangeSetName=name),
                     lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"),
                     f"change set {name} settled", budget_s=180.0)
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"change set {name} ended {desc['Status']!r}: {desc.get('StatusReason')!r}"
    )
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in desc["Changes"]}
    assert set(changes) == {"AliasUrl"}, f"only AliasUrl should change; the plan touches {sorted(changes)!r}"
    return name, changes["AliasUrl"]


def _not_found(fn) -> tuple:
    """The (code, message) a call is refused with; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, it returned {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing an AWS::Lambda::Url's create-only Qualifier replaces the URL: the old alias loses it and
    the new alias gets a different one, while a Cors-only change updates the same URL in place.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-xsvc-qual-")
    stack = ctx.unique_name("sim2real-xsvc-qual-")

    cfn.create_stack(StackName=stack, TemplateBody=_template(), Parameters=_params(fn, "blue", 300),
                     Capabilities=["CAPABILITY_IAM"], Tags=_LABEL)
    ctx.on_cleanup(lambda s=stack: _destroy(cfn, s))
    created = _settled(cfn, stack)
    assert created == "CREATE_COMPLETE", f"the stack ended {created!r}, not CREATE_COMPLETE"
    first = lam.get_function_url_config(FunctionName=fn, Qualifier="blue")

    in_place, change = _plan_update(ctx, cfn, stack, _params(fn, "blue", 600))
    assert (change["Action"], change["Replacement"]) == ("Modify", "False"), (
        f"a Cors.MaxAge change must modify the URL in place; the plan says "
        f"{(change['Action'], change['Replacement'])!r}"
    )
    cfn.execute_change_set(StackName=stack, ChangeSetName=in_place)
    after_age = _settled(cfn, stack)
    assert after_age == "UPDATE_COMPLETE", f"the MaxAge update ended {after_age!r}"
    aged = lam.get_function_url_config(FunctionName=fn, Qualifier="blue")
    assert aged["Cors"].get("MaxAge") == 600, f"MaxAge read back {aged['Cors'].get('MaxAge')!r}, expected 600"
    assert aged["FunctionUrl"] == first["FunctionUrl"], "an in-place Cors update must keep the same URL"

    moved, change = _plan_update(ctx, cfn, stack, _params(fn, "green", 600))
    assert (change["Action"], change["Replacement"]) == ("Modify", "True"), (
        f"a Qualifier change must replace the URL; the plan says "
        f"{(change['Action'], change['Replacement'])!r}"
    )
    targets = {(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
               for d in change["Details"] if d["Target"].get("Attribute") == "Properties"}
    assert ("Qualifier", "Always") in targets, (
        f"the plan must mark Qualifier as always requiring recreation; property details {sorted(targets)!r}"
    )
    cfn.execute_change_set(StackName=stack, ChangeSetName=moved)
    after_move = _settled(cfn, stack)
    assert after_move == "UPDATE_COMPLETE", f"the Qualifier update ended {after_move!r}"

    second = lam.get_function_url_config(FunctionName=fn, Qualifier="green")
    assert second["FunctionUrl"] != first["FunctionUrl"], "the replacement URL must differ from the old one"
    assert (second["AuthType"], second["Cors"].get("MaxAge")) == ("AWS_IAM", 600), (
        f"the replacement must carry the template's settings; got "
        f"{(second['AuthType'], second['Cors'].get('MaxAge'))!r}"
    )
    physical = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="AliasUrl")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == second["FunctionArn"], (
        "the stack must now track the URL of the green alias"
    )

    got = _not_found(lambda: lam.get_function_url_config(FunctionName=fn, Qualifier="blue"))
    want = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert got == want, f"the replaced URL on blue must be gone; GetFunctionUrlConfig gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
