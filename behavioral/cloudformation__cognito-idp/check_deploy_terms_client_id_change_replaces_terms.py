"""deploy-terms-client-id-change-replaces-terms."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-terms-client-id-change-replaces-terms"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-idp"]

_LINK = "https://example.com/legal/terms"


def _template(pool_name: str, terms_client: str) -> str:
    """A pool with two app clients and terms-of-use attached to ``terms_client``."""
    client = {"Type": "AWS::Cognito::UserPoolClient", "Properties": {"UserPoolId": {"Ref": "Pool"}}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Pool": {"Type": "AWS::Cognito::UserPool",
                     "Properties": {"UserPoolName": pool_name, "UserPoolTier": "ESSENTIALS",
                                    "UserPoolTags": {"sim2real": CHECK}}},
            "WebClient": client,
            "MobileClient": client,
            "Terms": {"Type": "AWS::Cognito::Terms",
                      "Properties": {"UserPoolId": {"Ref": "Pool"},
                                     "ClientId": {"Ref": terms_client},
                                     "TermsName": "terms-of-use", "TermsSource": "LINK",
                                     "Enforcement": "NONE",
                                     "Links": {"cognito:default": _LINK}}},
        },
        "Outputs": {
            "PoolId": {"Value": {"Ref": "Pool"}},
            "WebClientId": {"Value": {"Ref": "WebClient"}},
            "MobileClientId": {"Value": {"Ref": "MobileClient"}},
            "TermsId": {"Value": {"Fn::GetAtt": ["Terms", "TermsId"]}},
        },
    })


def _settle(cfn, stack: str) -> dict:
    """The stack once its status is terminal (no *_IN_PROGRESS), within ten minutes."""
    deadline = time.monotonic() + 600
    while True:
        found = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if not found["StackStatus"].endswith("_IN_PROGRESS"):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {found['StackStatus']!r} after 600 s")
        time.sleep(5)


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack and wait until CloudFormation no longer knows it, or raise."""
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


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _listed_terms(idp, pool_id: str) -> list:
    """Every terms id of the pool across ListTerms pages (no paginator exists)."""
    ids, token = [], None
    while True:
        page = idp.list_terms(UserPoolId=pool_id, **({"NextToken": token} if token else {}))
        ids += [t["TermsId"] for t in page["Terms"]]
        token = page.get("NextToken")
        if not token:
            return ids


def _terms_failure(call) -> tuple[str, str]:
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the replaced terms still resolve: {outcome!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Moving a CloudFormation Terms resource to another app client replaces it: the change set
    marks it for replacement, a new terms id binds the new client and the old terms are gone.
    """
    cfn = ctx.client("cloudformation")
    idp = ctx.client("cognito-idp")
    stack = ctx.unique_name("sim2real-xsvc-terms-")
    pool_name = ctx.unique_name("sim2real-xsvc-terms-")

    cfn.create_stack(StackName=stack, TemplateBody=_template(pool_name, "WebClient"),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack))
    created = _settle(cfn, stack)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack create ended {created['StackStatus']!r}"
    )
    first = _outputs(created)
    pool_id, web, mobile, old_terms = (first["PoolId"], first["WebClientId"],
                                       first["MobileClientId"], first["TermsId"])
    bound = idp.describe_terms(UserPoolId=pool_id, TermsId=old_terms)["Terms"]
    assert (bound["ClientId"], bound["Links"]) == (web, {"cognito:default": _LINK}), (
        f"the deployed terms bind the web client: {bound['ClientId'] == web}; "
        f"links {bound['Links']!r}"
    )

    change_set = cfn.create_change_set(
        StackName=stack, ChangeSetName="move-terms", ChangeSetType="UPDATE",
        TemplateBody=_template(pool_name, "MobileClient"))["Id"]
    cfn.get_waiter("change_set_create_complete").wait(
        ChangeSetName=change_set, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in cfn.describe_change_set(ChangeSetName=change_set)["Changes"]}
    assert set(changes) == {"Terms"}, f"the client move changes {sorted(changes)!r}"
    terms_change = changes["Terms"]
    assert (terms_change["Action"], terms_change["Replacement"]) == ("Modify", "True"), (
        f"the Terms change is Action={terms_change['Action']!r}, "
        f"Replacement={terms_change['Replacement']!r}"
    )
    causes = {(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
              for d in terms_change["Details"] if d["Target"].get("Attribute") == "Properties"}
    assert ("ClientId", "Always") in causes, f"the replacement is caused by {sorted(causes)!r}"

    cfn.execute_change_set(ChangeSetName=change_set)
    updated = _settle(cfn, stack)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"stack update ended {updated['StackStatus']!r}"
    )
    second = _outputs(updated)
    new_terms = second["TermsId"]
    assert new_terms != old_terms, "the Terms id did not change across the client move"
    assert (second["PoolId"], second["WebClientId"], second["MobileClientId"]) == (
        pool_id, web, mobile), "the pool or its clients changed across the Terms move"

    moved = idp.describe_terms(UserPoolId=pool_id, TermsId=new_terms)["Terms"]
    assert (moved["ClientId"], moved["TermsName"]) == (mobile, "terms-of-use"), (
        f"the replacement terms bind the mobile client: {moved['ClientId'] == mobile}; "
        f"name {moved['TermsName']!r}"
    )
    gone = _terms_failure(lambda: idp.describe_terms(UserPoolId=pool_id, TermsId=old_terms))
    assert gone == ("ResourceNotFoundException", "Terms does not exist."), (
        f"DescribeTerms on the replaced terms answered {gone!r}"
    )
    # ListTerms may trail the replacement; poll until it converges on the new terms alone.
    deadline = time.monotonic() + 60
    while _listed_terms(idp, pool_id) != [new_terms]:
        if time.monotonic() > deadline:
            listed = _listed_terms(idp, pool_id)
            raise AssertionError(f"ListTerms holds {len(listed)} terms, not only the new one")
        time.sleep(3)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
