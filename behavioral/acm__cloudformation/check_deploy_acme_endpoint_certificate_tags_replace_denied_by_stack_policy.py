"""deploy-acme-endpoint-certificate-tags-replace-denied-by-stack-policy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-acme-endpoint-certificate-tags-replace-denied-by-stack-policy"
GROUP = "deploy"
SERVICES = ["acm", "cloudformation"]

_ENDPOINT_ARN = re.compile(r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:\d{12}:acme-endpoint/[A-Za-z0-9-]+$")
_STABLE = {"CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "DELETE_COMPLETE"}
_BROKEN = {
    "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "DELETE_FAILED",
    "UPDATE_ROLLBACK_FAILED", "IMPORT_ROLLBACK_COMPLETE", "IMPORT_ROLLBACK_FAILED",
}
_NO_REPLACE = json.dumps({
    "Statement": [
        {"Effect": "Deny", "Action": "Update:Replace", "Principal": "*",
         "Resource": "LogicalResourceId/Endpoint"},
        {"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"},
    ]
})
_ANY_UPDATE = json.dumps({
    "Statement": [{"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"}]
})


def _template(cert_tag: str, label: str) -> str:
    return json.dumps({
        "Resources": {
            "Endpoint": {
                "Type": "AWS::CertificateManager::AcmeEndpoint",
                "Properties": {
                    "AuthorizationBehavior": "PRE_APPROVED",
                    "CertificateAuthority": {"PublicCertificateAuthority": {}},
                    "Contact": "NOT_REQUIRED",
                    "CertificateTags": [{"Key": "issued-by", "Value": cert_tag}],
                    "Tags": [{"Key": "sim2real", "Value": label}],
                },
            }
        }
    })


def _settle(cfn, stack: str) -> str:
    """Poll the stack to a resting status; raise on a failed one or when time runs out."""
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in _STABLE:
            return status
        if status in _BROKEN:
            raise AssertionError(f"stack reached {status}")
        time.sleep(2)
    raise AssertionError("stack did not settle within 600 s")


def _drop_stack(cfn, stack: str) -> None:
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


def _physical(cfn, stack: str) -> str:
    return cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Endpoint")[
        "StackResourceDetail"]["PhysicalResourceId"]


def _cert_tags(acm, arn: str) -> list:
    return acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]["CertificateTags"]


def _gone(acm, arn: str) -> tuple[str, str]:
    """Poll Describe on a replaced endpoint until it is refused; return (code, message)."""
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            acm.describe_acme_endpoint(AcmeEndpointArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        time.sleep(2)
    raise AssertionError("the replaced endpoint still describes 180 s after the update")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack policy denying Update:Replace blocks a CertificateTags change on an ACME endpoint,
    which is create-only, but not a Tags change; the policy alone is what refused it, as the
    identical change succeeds and replaces the endpoint once a new policy allows replacement.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-certificatemanager-acmeendpoint.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/protect-stack-resources.html
    """
    acm = ctx.client("acm")
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-xsvc-acmetags-")

    ctx.on_cleanup(lambda s=stack: _drop_stack(cfn, s))
    cfn.create_stack(
        StackName=stack,
        TemplateBody=_template("first", "one"),
        StackPolicyBody=_NO_REPLACE,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _settle(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack settled at {status!r}, expected CREATE_COMPLETE"
    original = _physical(cfn, stack)
    assert _ENDPOINT_ARN.match(original), f"endpoint physical id has an unexpected shape: {original!r}"
    assert _cert_tags(acm, original) == [{"Key": "issued-by", "Value": "first"}], (
        f"new endpoint CertificateTags: {_cert_tags(acm, original)!r}"
    )

    # Control: Tags update in place, so the deny on replacement does not apply.
    cfn.update_stack(StackName=stack, TemplateBody=_template("first", "two"))
    status = _settle(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"stack settled at {status!r}, expected UPDATE_COMPLETE"
    assert _physical(cfn, stack) == original, "a Tags-only update changed the endpoint ARN"
    tag_map = {
        t["Key"]: t["Value"] for t in acm.list_tags_for_resource(ResourceArn=original)["Tags"]
    }
    assert tag_map.get("sim2real") == "two", f"endpoint tags after the in-place update: {tag_map!r}"

    # The create-only change needs a replacement, which the policy denies.
    cfn.update_stack(StackName=stack, TemplateBody=_template("second", "two"))
    final = _settle(cfn, stack)
    assert final == "UPDATE_ROLLBACK_COMPLETE", f"denied replacement left the stack {final!r}"
    failed = [
        e for e in cfn.describe_stack_events(StackName=stack)["StackEvents"]
        if e["LogicalResourceId"] == "Endpoint" and e["ResourceStatus"] == "UPDATE_FAILED"
    ]
    assert failed, "no UPDATE_FAILED event was recorded for the endpoint"
    assert _physical(cfn, stack) == original, "the denied update still swapped the endpoint"
    kept = acm.describe_acme_endpoint(AcmeEndpointArn=original)["AcmeEndpoint"]
    assert kept["Status"] == "ACTIVE", f"original endpoint after the denied update: {kept['Status']!r}"
    assert kept.get("CertificateTags") == [{"Key": "issued-by", "Value": "first"}], (
        f"original endpoint CertificateTags after the denied update: {kept.get('CertificateTags')!r}"
    )

    # Restore: allow replacement and send the identical change again.
    cfn.set_stack_policy(StackName=stack, StackPolicyBody=_ANY_UPDATE)
    cfn.update_stack(StackName=stack, TemplateBody=_template("second", "two"))
    status = _settle(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"stack settled at {status!r}, expected UPDATE_COMPLETE"
    replacement = _physical(cfn, stack)
    assert _ENDPOINT_ARN.match(replacement), f"replacement id has an unexpected shape: {replacement!r}"
    assert replacement != original, "the CertificateTags change kept the same endpoint ARN"
    assert _cert_tags(acm, replacement) == [{"Key": "issued-by", "Value": "second"}], (
        f"replacement endpoint CertificateTags: {_cert_tags(acm, replacement)!r}"
    )
    code, message = _gone(acm, original)
    assert code == "ResourceNotFoundException", f"Describe of the replaced endpoint answered {code!r}"
    prefix, suffix = "Could not find ACME endpoint ", "."
    assert message.startswith(prefix) and message.endswith(suffix), (
        "the not-found message does not follow 'Could not find ACME endpoint <arn>.'"
    )
    assert message[len(prefix):-len(suffix)] == original, (
        "the not-found message names another ARN than the replaced endpoint"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
