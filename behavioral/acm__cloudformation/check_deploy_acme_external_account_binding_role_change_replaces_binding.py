"""deploy-acme-external-account-binding-role-change-replaces-binding."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-acme-external-account-binding-role-change-replaces-binding"
GROUP = "deploy"
SERVICES = ["acm", "cloudformation"]

_ENDPOINT_ARN = re.compile(r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:\d{12}:acme-endpoint/[A-Za-z0-9-]+$")
_EAB_ARN = re.compile(
    r"^(arn:aws[a-z-]*:acm:[a-z0-9-]+:\d{12}:acme-endpoint/[A-Za-z0-9-]+)"
    r"/acme-external-account-binding/[A-Za-z0-9-]+$"
)
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/.+$")
_DONE = {"CREATE_COMPLETE", "UPDATE_COMPLETE"}
_FAILED = {
    "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED", "DELETE_FAILED", "DELETE_COMPLETE",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _template(role_arn: str | None, label: str) -> str:
    """An ACME endpoint and, when ``role_arn`` is given, one binding that uses that role."""
    resources: dict = {
        "Endpoint": {
            "Type": "AWS::CertificateManager::AcmeEndpoint",
            "Properties": {
                "AuthorizationBehavior": "PRE_APPROVED",
                "CertificateAuthority": {"PublicCertificateAuthority": {}},
                "Contact": "NOT_REQUIRED",
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            },
        }
    }
    if role_arn:
        resources["Binding"] = {
            "Type": "AWS::CertificateManager::AcmeExternalAccountBinding",
            "Properties": {
                "AcmeEndpointArn": {"Fn::GetAtt": ["Endpoint", "AcmeEndpointArn"]},
                "RoleArn": role_arn,
                "Tags": [{"Key": "sim2real", "Value": label}],
            },
        }
    return json.dumps({"Resources": resources})


def _role(ctx, iam, prefix: str) -> str:
    """A role the ACME service principal may assume, with an inline issuing permission."""
    name = ctx.unique_name(prefix)[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "acm-acme.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert _ROLE_ARN.match(arn), f"role ARN has an unexpected shape: {arn!r}"
    iam.put_role_policy(
        RoleName=name,
        PolicyName="acme-issue",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "acm:RequestCertificate", "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="acme-issue"), "NoSuchEntity"
    ))
    return arn


def _await_assumable(ctx, acm, endpoint_arn: str, role_arn: str) -> None:
    """Prove ACM can use the new role: create and delete one binding, retrying AccessDenied."""
    pause = 1.0
    for attempt in range(10):
        try:
            arn = acm.create_acme_external_account_binding(
                AcmeEndpointArn=endpoint_arn,
                RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ExternalAccountBinding"]["AcmeExternalAccountBindingArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
            continue
        ctx.on_cleanup(_teardown(
            lambda a=arn: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=a),
            "ResourceNotFoundException",
        ))
        acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=arn)
        return
    raise AssertionError("unreachable: the probe loop returns or raises")


def _rest(cfn, stack: str) -> str:
    """Poll until the stack completes; raise naming the failed resources otherwise."""
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in _DONE:
            return status
        if status in _FAILED:
            failed = sorted({
                e["LogicalResourceId"]
                for e in cfn.describe_stack_events(StackName=stack)["StackEvents"]
                if e["ResourceStatus"].endswith("_FAILED")
            })
            raise AssertionError(f"stack ended at {status}; failed resources {failed!r}")
        time.sleep(2)
    raise AssertionError("stack did not complete within 600 s")


def _delete_stack(cfn, stack: str) -> None:
    """Delete the stack and wait until it is DELETE_COMPLETE or no longer described."""
    cfn.delete_stack(StackName=stack)
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError("stack delete ended DELETE_FAILED")
        time.sleep(2)
    raise AssertionError("stack delete did not finish within 300 s")


def _physical(cfn, stack: str, logical: str) -> str:
    return cfn.describe_stack_resource(StackName=stack, LogicalResourceId=logical)[
        "StackResourceDetail"]["PhysicalResourceId"]


def _bindings(acm, endpoint_arn: str) -> set[str]:
    found: set[str] = set()
    token = None
    for _ in range(20):
        kwargs = {"AcmeEndpointArn": endpoint_arn}
        if token:
            kwargs["NextToken"] = token
        page = acm.list_acme_external_account_bindings(**kwargs)
        found |= {b["AcmeExternalAccountBindingArn"] for b in page["ExternalAccountBindings"]}
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("binding listing ran past 20 pages")


def _refused(acm, binding_arn: str) -> tuple[str, str]:
    """Poll Describe on a replaced binding until it is refused; return (code, message)."""
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            acm.describe_acme_external_account_binding(AcmeExternalAccountBindingArn=binding_arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        time.sleep(2)
    raise AssertionError("the replaced binding still describes 120 s after the update")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing RoleArn on an AcmeExternalAccountBinding replaces the binding, as RoleArn is
    create-only: a new binding carries the new role and the old one is deleted; Tags change in place.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-certificatemanager-acmeexternalaccountbinding.html
    """
    acm = ctx.client("acm")
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    first_role = _role(ctx, iam, "sim2real-xsvc-eabrole-a-")
    second_role = _role(ctx, iam, "sim2real-xsvc-eabrole-b-")

    stack = ctx.unique_name("sim2real-xsvc-acmeeab-")
    ctx.on_cleanup(lambda s=stack: _delete_stack(cfn, s))
    cfn.create_stack(
        StackName=stack, TemplateBody=_template(None, "one"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    status = _rest(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack completed at {status!r}, expected CREATE_COMPLETE"
    endpoint_arn = _physical(cfn, stack, "Endpoint")
    assert _ENDPOINT_ARN.match(endpoint_arn), f"endpoint id has an unexpected shape: {endpoint_arn!r}"
    for role_arn in (first_role, second_role):
        _await_assumable(ctx, acm, endpoint_arn, role_arn)

    cfn.update_stack(StackName=stack, TemplateBody=_template(first_role, "one"))
    status = _rest(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"stack completed at {status!r}, expected UPDATE_COMPLETE"
    original = _physical(cfn, stack, "Binding")
    shape = _EAB_ARN.match(original)
    assert shape and shape.group(1) == endpoint_arn, f"binding id is not under the endpoint: {original!r}"
    held = acm.describe_acme_external_account_binding(AcmeExternalAccountBindingArn=original)[
        "ExternalAccountBinding"]
    assert held["RoleArn"] == first_role, "the deployed binding does not carry the first role"

    # Control: a Tags change is applied to the same binding.
    cfn.update_stack(StackName=stack, TemplateBody=_template(first_role, "two"))
    status = _rest(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"stack completed at {status!r}, expected UPDATE_COMPLETE"
    assert _physical(cfn, stack, "Binding") == original, "a Tags-only update replaced the binding"
    tag_map = {
        t["Key"]: t["Value"] for t in acm.list_tags_for_resource(ResourceArn=original)["Tags"]
    }
    assert tag_map.get("sim2real") == "two", f"binding tags after the in-place update: {tag_map!r}"

    cfn.update_stack(StackName=stack, TemplateBody=_template(second_role, "two"))
    status = _rest(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"stack completed at {status!r}, expected UPDATE_COMPLETE"
    replacement = _physical(cfn, stack, "Binding")
    shape = _EAB_ARN.match(replacement)
    assert shape and shape.group(1) == endpoint_arn, f"new binding id is not under the endpoint: {replacement!r}"
    assert replacement != original, "the RoleArn change kept the same binding ARN"
    swapped = acm.describe_acme_external_account_binding(AcmeExternalAccountBindingArn=replacement)[
        "ExternalAccountBinding"]
    assert swapped["RoleArn"] == second_role, "the replacement binding does not carry the second role"

    code, message = _refused(acm, original)
    assert code == "ResourceNotFoundException", f"Describe of the replaced binding answered {code!r}"
    prefix, suffix = "Could not find ACME external account binding ", "."
    assert message.startswith(prefix) and message.endswith(suffix), (
        "the not-found message does not follow 'Could not find ACME external account binding <arn>.'"
    )
    assert message[len(prefix):-len(suffix)] == original, (
        "the not-found message names another ARN than the replaced binding"
    )
    deadline = time.monotonic() + 60
    while True:
        listed = _bindings(acm, endpoint_arn)
        if (original not in listed and replacement in listed) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert original not in listed and replacement in listed, (
        f"endpoint lists old={original in listed}, new={replacement in listed}; expected only the new"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
