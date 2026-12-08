"""deploy-terms-declared-terms-id-not-honoured."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-terms-declared-terms-id-not-honoured"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "cognito-idp"]

_DONE = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED",
})
_UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_POOL_ID = re.compile(r"^[\w-]+_[0-9a-zA-Z]+$")


def _settle(cfn, stack_id: str, budget_s: float = 600.0) -> dict:
    """Read the stack until its status is terminal."""
    give_up = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in _DONE:
            return stack
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and require it to reach DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final['StackStatus']!r}")


def _failure_reasons(cfn, stack_id: str) -> list:
    """The failed resource events, for a readable assertion message."""
    events = cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
    return [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in events if e["ResourceStatus"].endswith("FAILED")]


def _template(pool_name: str, client_name: str, declared_id: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Pool": {"Type": "AWS::Cognito::UserPool", "Properties": {
                "UserPoolName": pool_name,
                "UserPoolTags": {"sim2real": CHECK},
            }},
            "AppClient": {"Type": "AWS::Cognito::UserPoolClient", "Properties": {
                "UserPoolId": {"Ref": "Pool"}, "ClientName": client_name,
            }},
            "Doc": {"Type": "AWS::Cognito::Terms", "Properties": {
                "UserPoolId": {"Ref": "Pool"},
                "ClientId": {"Ref": "AppClient"},
                "TermsId": declared_id,
                "TermsName": "privacy-policy",
                "TermsSource": "LINK",
                "Enforcement": "NONE",
                "Links": {"cognito:default": "https://example.com/privacy"},
            }},
        },
        "Outputs": {
            "PoolOut": {"Value": {"Ref": "Pool"}},
            "TermsIdOut": {"Value": {"Fn::GetAtt": ["Doc", "TermsId"]}},
        },
    })


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Terms template that declares the read-only TermsId deploys, and Fn::GetAtt TermsId answers
    the id Cognito minted, which DescribeTerms and ListTerms serve, never the declared one."""
    cfn, idp = ctx.client("cloudformation"), ctx.client("cognito-idp")
    stack_name = ctx.unique_name("sim2real-xsvc-termsid-")
    declared = str(uuid.uuid4())

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(f"{stack_name}-pool", f"{stack_name}-app", declared),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))

    stack = _settle(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the template declaring TermsId ended {stack['StackStatus']!r}: "
        f"{_failure_reasons(cfn, stack_id)!r}"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    pool_id, terms_id = outputs.get("PoolOut", ""), outputs.get("TermsIdOut", "")
    assert _POOL_ID.match(pool_id), f"Ref of the pool was {pool_id!r}"
    assert _UUID4.match(terms_id), f"Fn::GetAtt TermsId was {terms_id!r}, not a version-4 UUID"
    assert terms_id != declared, "Fn::GetAtt TermsId answered the template's declared value"

    described = idp.describe_terms(UserPoolId=pool_id, TermsId=terms_id)["Terms"]
    assert (described["TermsId"], described["TermsName"]) == (terms_id, "privacy-policy"), (
        f"DescribeTerms by the GetAtt id returned {described['TermsId']!r} "
        f"named {described['TermsName']!r}"
    )

    listed, token = [], None
    while True:
        page = idp.list_terms(UserPoolId=pool_id, **({"NextToken": token} if token else {}))
        listed.extend(t["TermsId"] for t in page.get("Terms", []))
        token = page.get("NextToken")
        if not token:
            break
    assert listed == [terms_id], f"ListTerms of the stack's pool held {listed!r}"

    try:
        got = idp.describe_terms(UserPoolId=pool_id, TermsId=declared)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the declared TermsId is describable: {got!r}")
    assert refusal == ("ResourceNotFoundException", "Terms does not exist."), (
        f"DescribeTerms of the declared TermsId gave {refusal!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
