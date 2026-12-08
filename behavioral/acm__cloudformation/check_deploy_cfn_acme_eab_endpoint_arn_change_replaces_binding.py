"""deploy-cfn-acme-eab-endpoint-arn-change-replaces-binding."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-acme-eab-endpoint-arn-change-replaces-binding"
GROUP = "deploy"
SERVICES = ["acm", "cloudformation"]

ENDPOINT_ARN = re.compile(r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:[0-9]{12}:acme-endpoint/[a-zA-Z0-9-]+$")
BINDING_SUFFIX = re.compile(r"^/acme-external-account-binding/[a-zA-Z0-9-]+$")
SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _template(binding_target: str, tier: str) -> str:
    """Two ACME endpoints and one binding attached to ``binding_target``, tagged with ``tier``."""
    endpoint = {
        "Type": "AWS::CertificateManager::AcmeEndpoint",
        "Properties": {
            "AuthorizationBehavior": "PRE_APPROVED",
            "Contact": "NOT_REQUIRED",
            "CertificateAuthority": {"PublicCertificateAuthority": {}},
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    }
    body = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"BindingRoleArn": {"Type": "String"}},
        "Resources": {
            "EndpointOne": endpoint,
            "EndpointTwo": endpoint,
            "Binding": {
                "Type": "AWS::CertificateManager::AcmeExternalAccountBinding",
                "Properties": {
                    "AcmeEndpointArn": {"Fn::GetAtt": [binding_target, "AcmeEndpointArn"]},
                    "RoleArn": {"Ref": "BindingRoleArn"},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": tier}],
                },
            },
        },
        "Outputs": {
            "One": {"Value": {"Fn::GetAtt": ["EndpointOne", "AcmeEndpointArn"]}},
            "Two": {"Value": {"Fn::GetAtt": ["EndpointTwo", "AcmeEndpointArn"]}},
        },
    }
    return json.dumps(body)


def _settle(cfn, stack_name: str, token: str, budget_s: float) -> dict:
    """The stack once the operation started with ``token`` is terminal; an earlier one never answers."""
    deadline = time.monotonic() + budget_s
    while True:
        events = cfn.describe_stack_events(StackName=stack_name)["StackEvents"]
        status = next((e["ResourceStatus"] for e in events
                       if e["LogicalResourceId"] == stack_name
                       and e.get("ClientRequestToken") == token
                       and e["ResourceStatus"] in SETTLED), None)
        if status is not None:
            stack = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]
            if stack["StackStatus"] == status:
                return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"this operation reached no terminal stack event in {budget_s:.0f}s")
        time.sleep(2)


def _budget(ctx, default_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(30.0, min(default_s, left - 120.0))


def _delete_stack(cfn, stack_name: str) -> None:
    cfn.delete_stack(StackName=stack_name)
    deadline = time.monotonic() + 600
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended in {status!r}")
        time.sleep(2)


def _delete_role(iam, role_name: str) -> None:
    try:
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _binding_arn(cfn, stack_name: str) -> str:
    detail = cfn.describe_stack_resource(StackName=stack_name, LogicalResourceId="Binding")
    return detail["StackResourceDetail"]["PhysicalResourceId"]


def _listed(acm, endpoint_arn: str) -> set:
    arns, kwargs = set(), {"AcmeEndpointArn": endpoint_arn}
    while True:
        page = acm.list_acme_external_account_bindings(**kwargs)
        arns.update(b["AcmeExternalAccountBindingArn"] for b in page["ExternalAccountBindings"])
        if not page.get("NextToken"):
            return arns
        kwargs["NextToken"] = page["NextToken"]


def _tags_of(acm, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in acm.list_tags_for_resource(ResourceArn=arn)["Tags"]}


def _failed_resources(cfn, stack_name: str) -> dict:
    failed, kwargs = {}, {"StackName": stack_name}
    while True:
        page = cfn.describe_stack_events(**kwargs)
        for event in page["StackEvents"]:
            if event["ResourceStatus"] == "CREATE_FAILED" and event["LogicalResourceId"] != stack_name:
                failed[event["LogicalResourceId"]] = event.get("ResourceStatusReason")
        if not page.get("NextToken"):
            return failed
        kwargs["NextToken"] = page["NextToken"]


def _create_with_fresh_role(ctx, cfn, params, role_arn: str) -> tuple:
    """Create the stack; retry only while the binding alone fails because the new role has not
    propagated yet: ACM cannot assume it, or the caller cannot yet pass it."""
    propagation_refusals = (
        f"Unable to assume role for {role_arn}.",
        f"is not authorized to perform: iam:PassRole on resource: {role_arn} ",
    )
    for attempt in range(4):
        stack_name = ctx.unique_name("sim2real-xsvc-eab-stack-")
        token = str(uuid.uuid4())
        cfn.create_stack(StackName=stack_name, TemplateBody=_template("EndpointOne", "first"),
                         Parameters=params, Tags=[{"Key": "sim2real", "Value": CHECK}],
                         ClientRequestToken=token)
        ctx.on_cleanup(lambda name=stack_name: _delete_stack(cfn, name))
        stack = _settle(cfn, stack_name, token, _budget(ctx, 420))
        if stack["StackStatus"] == "CREATE_COMPLETE":
            return stack_name, stack
        failed = _failed_resources(cfn, stack_name)
        reason = failed.get("Binding") or ""
        propagating = (set(failed) == {"Binding"} and "Error Code: AccessDeniedException;" in reason
                       and any(refusal in reason for refusal in propagation_refusals))
        if not propagating or attempt == 3:
            raise AssertionError(
                f"stack create ended in {stack['StackStatus']!r}; failed resources {failed!r}"
            )
        _delete_stack(cfn, stack_name)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack update that points an AcmeExternalAccountBinding at another endpoint replaces it:
    a new binding under the new endpoint, the old one deleted, while a tag-only update keeps it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-certificatemanager-acmeexternalaccountbinding.html
    """
    cfn = ctx.client("cloudformation")
    acm = ctx.client("acm")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-xsvc-eab-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "acm-acme.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::[0-9]{12}:role/" + re.escape(role_name), role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )

    params = [{"ParameterKey": "BindingRoleArn", "ParameterValue": role_arn}]
    stack_name, stack = _create_with_fresh_role(ctx, cfn, params, role_arn)
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    one, two = outputs["One"], outputs["Two"]
    assert ENDPOINT_ARN.match(one) and ENDPOINT_ARN.match(two) and one != two, (
        f"expected two distinct ACME endpoint ARNs, got {one!r} and {two!r}"
    )

    original = _binding_arn(cfn, stack_name)
    assert original.startswith(one) and BINDING_SUFFIX.match(original[len(one):]), (
        "the binding's physical id must be an external-account-binding ARN under the first "
        f"endpoint; endpoint {one!r}, binding {original!r}"
    )
    first = acm.describe_acme_external_account_binding(
        AcmeExternalAccountBindingArn=original)["ExternalAccountBinding"]
    assert (first["AcmeEndpointArn"], first["RoleArn"]) == (one, role_arn), (
        f"binding reads back endpoint={first['AcmeEndpointArn']!r} role={first['RoleArn']!r}"
    )

    # A mutable property changes in place: same physical id, new tag value.
    token = str(uuid.uuid4())
    cfn.update_stack(StackName=stack_name, TemplateBody=_template("EndpointOne", "second"),
                     Parameters=params, ClientRequestToken=token)
    stack = _settle(cfn, stack_name, token, _budget(ctx, 300))
    assert stack["StackStatus"] == "UPDATE_COMPLETE", (
        f"tag-only update ended in {stack['StackStatus']!r}"
    )
    assert _binding_arn(cfn, stack_name) == original, (
        "a tag-only update must keep the same binding, got a new physical id"
    )
    assert _tags_of(acm, original).get("tier") == "second", (
        f"binding tags after the in-place update: {_tags_of(acm, original)!r}"
    )

    # The create-only AcmeEndpointArn changes: the binding is replaced.
    token = str(uuid.uuid4())
    cfn.update_stack(StackName=stack_name, TemplateBody=_template("EndpointTwo", "second"),
                     Parameters=params, ClientRequestToken=token)
    stack = _settle(cfn, stack_name, token, _budget(ctx, 300))
    assert stack["StackStatus"] == "UPDATE_COMPLETE", (
        f"endpoint-change update ended in {stack['StackStatus']!r}"
    )
    replacement = _binding_arn(cfn, stack_name)
    assert replacement != original, "changing AcmeEndpointArn kept the same binding ARN"
    assert replacement.startswith(two) and BINDING_SUFFIX.match(replacement[len(two):]), (
        "the replacement must be a binding ARN under the second endpoint; endpoint "
        f"{two!r}, binding {replacement!r}"
    )
    fresh = acm.describe_acme_external_account_binding(
        AcmeExternalAccountBindingArn=replacement)["ExternalAccountBinding"]
    assert (fresh["AcmeEndpointArn"], fresh["RoleArn"]) == (two, role_arn), (
        f"replacement reads back endpoint={fresh['AcmeEndpointArn']!r} role={fresh['RoleArn']!r}"
    )

    try:
        acm.describe_acme_external_account_binding(AcmeExternalAccountBindingArn=original)
        raise AssertionError("the replaced binding is still describable after UPDATE_COMPLETE")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "ResourceNotFoundException", (
            f"describing the replaced binding returned {code!r}"
        )
        message = exc.response["Error"]["Message"]
        assert message == f"Could not find ACME external account binding {original}.", (
            f"not-found message differs: {message.replace(original, '<arn>')!r}"
        )
    assert original not in _listed(acm, one), "the first endpoint still lists the replaced binding"
    assert replacement in _listed(acm, two), "the second endpoint does not list the replacement"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
