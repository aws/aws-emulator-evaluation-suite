"""deploy-terms-ref-to-undeclared-client-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-terms-ref-to-undeclared-client-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-idp"]


def _template(pool_name: str, client_ref: str) -> str:
    """A pool, one app client and a privacy policy whose ClientId is ``Ref`` of ``client_ref``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Pool": {"Type": "AWS::Cognito::UserPool",
                     "Properties": {"UserPoolName": pool_name, "UserPoolTier": "ESSENTIALS",
                                    "UserPoolTags": {"sim2real": CHECK}}},
            "App": {"Type": "AWS::Cognito::UserPoolClient",
                    "Properties": {"UserPoolId": {"Ref": "Pool"}}},
            "Policy": {"Type": "AWS::Cognito::Terms",
                       "Properties": {"UserPoolId": {"Ref": "Pool"},
                                      "ClientId": {"Ref": client_ref},
                                      "TermsName": "privacy-policy", "TermsSource": "LINK",
                                      "Enforcement": "NONE",
                                      "Links": {"cognito:default": "https://example.org/privacy"}}},
        },
        "Outputs": {
            "PoolId": {"Value": {"Ref": "Pool"}},
            "AppId": {"Value": {"Ref": "App"}},
            "PolicyId": {"Value": {"Fn::GetAtt": ["Policy", "TermsId"]}},
        },
    })


def _status_when_done(cfn, stack: str) -> dict:
    """The stack at its first status outside *_IN_PROGRESS, within ten minutes."""
    deadline = time.monotonic() + 600
    while True:
        found = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if not found["StackStatus"].endswith("_IN_PROGRESS"):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {found['StackStatus']!r} after 600 s")
        time.sleep(5)


def _drop_stack(cfn, stack: str) -> None:
    """Delete the stack, then wait until describing it reports it unknown, or raise."""
    cfn.delete_stack(StackName=stack)
    deadline = time.monotonic() + 300
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Message"] == f"Stack with id {stack} does not exist":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack teardown ended {status!r}")
        time.sleep(5)


def _error_of(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded: {outcome!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack refuses a template whose Terms ClientId refers to an undeclared client and
    creates no stack; the same template referring to its declared client deploys the terms.
    """
    cfn = ctx.client("cloudformation")
    idp = ctx.client("cognito-idp")
    refused_stack = ctx.unique_name("sim2real-xsvc-termsref-")
    pool_name = ctx.unique_name("sim2real-xsvc-termsref-")

    # Registered first: should the template be accepted, the stack it starts is still removed.
    ctx.on_cleanup(lambda: _drop_stack(cfn, refused_stack))
    got = _error_of(lambda: cfn.create_stack(
        StackName=refused_stack, TemplateBody=_template(pool_name, "MissingApp"),
        Tags=[{"Key": "sim2real", "Value": CHECK}]))
    want = ("ValidationError", "Template format error: Unresolved resource dependencies "
                               "[MissingApp] in the Resources block of the template")
    assert got == want, f"a Terms Ref to an undeclared client answered {got!r}, want {want!r}"
    absent = _error_of(lambda: cfn.describe_stacks(StackName=refused_stack))
    assert absent == ("ValidationError", f"Stack with id {refused_stack} does not exist"), (
        f"after the refusal DescribeStacks answered {absent!r}"
    )

    control_stack = ctx.unique_name("sim2real-xsvc-termsref-ok-")
    ctx.on_cleanup(lambda: _drop_stack(cfn, control_stack))
    cfn.create_stack(StackName=control_stack, TemplateBody=_template(pool_name, "App"),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    done = _status_when_done(cfn, control_stack)
    assert done["StackStatus"] == "CREATE_COMPLETE", f"control stack ended {done['StackStatus']!r}"
    out = {o["OutputKey"]: o["OutputValue"] for o in done["Outputs"]}
    terms = idp.describe_terms(UserPoolId=out["PoolId"], TermsId=out["PolicyId"])["Terms"]
    assert (terms["ClientId"], terms["TermsName"]) == (out["AppId"], "privacy-policy"), (
        f"the deployed terms bind the declared client: {terms['ClientId'] == out['AppId']}, "
        f"named {terms['TermsName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
