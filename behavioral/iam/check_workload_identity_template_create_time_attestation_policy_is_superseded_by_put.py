"""workload-identity-template-create-time-attestation-policy-is-superseded-by-put."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workload-identity-template-create-time-attestation-policy-is-superseded-by-put"
GROUP = "workload-identity"
SERVICES = ["iam"]

_PATTERN = "{aws:WorkloadAttestation/aws/eks/ClusterName}/svc/{aws:WorkloadAttestation/aws/eks/Namespace}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _policy(account: str, namespace: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "pods.eks.amazonaws.com"},
            "Action": "sts:IssueWorkloadIdentityContext",
            "Condition": {"StringEquals": {
                "aws:SourceAccount": account,
                "aws:WorkloadAttestation/aws/eks/Namespace": namespace,
            }},
        }],
    }, separators=(",", ":"))


def _delete_provider(iam, arn: str, budget_s: float) -> None:
    """Delete the provider and wait for its deletion task to finish."""
    task = iam.delete_workload_identity_provider(WorkloadIdentityProviderArn=arn).get("DeletionTaskId")
    if not task:
        return
    deadline = time.monotonic() + budget_s
    while True:
        status = iam.get_workload_identity_provider_deletion_status(DeletionTaskId=task)["Status"]
        if status == "SUCCEEDED":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"provider deletion ended at status {status!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An attestation policy given to CreateWorkloadIdentityTemplate is the one the policy read returns;
    a later put replaces it whole, and after a policy delete the template stays readable.
    """
    iam = ctx.client("iam")
    provider_name = ctx.unique_name("sim2real-wipc-")
    template_name = ctx.unique_name("sim2real-witc-")

    provider = iam.create_workload_identity_provider(
        ProviderName=provider_name, Scheme="NONE", ResourceScope="ACCOUNT",
        Description="provider for a template carrying a create-time policy",
        Tags=[{"Key": "sim2real", "Value": "witc"}],
    )
    provider_arn = provider["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_provider(iam, provider_arn, 120.0), "NoSuchEntity"))
    assert provider_arn == f"arn:aws:iam::{ctx.account}:workload-identity-provider/{provider_name}", (
        f"provider ARN has an unexpected form: {provider_arn!r}"
    )

    first = _policy(ctx.account, "inventory")
    created = iam.create_workload_identity_template(
        Name=template_name, ResourceScope="ACCOUNT", WorkloadIdentityProviderArn=provider_arn,
        PathPattern=_PATTERN, AttestationPolicy=first,
    )
    template_arn = created["Arn"]
    template_id = created["TemplateId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_workload_identity_template(WorkloadIdentityTemplateArn=template_arn), "NoSuchEntity"))
    assert template_arn == f"arn:aws:iam::{ctx.account}:workload-identity-template/{template_name}", (
        f"template ARN has an unexpected form: {template_arn!r}"
    )
    assert isinstance(template_id, str) and re.fullmatch(r"\w{16,128}", template_id), (
        f"template id {template_id!r} is not 16 to 128 word characters"
    )

    got = iam.get_workload_identity_template_attestation_policy(WorkloadIdentityTemplateArn=template_arn)
    assert got["WorkloadIdentityTemplateArn"] == template_arn, (
        f"the policy read named template {got['WorkloadIdentityTemplateArn']!r}, not the one created"
    )
    assert got["AttestationPolicy"] == json.loads(first), (
        f"the create-time policy read back as {got['AttestationPolicy']!r}"
    )

    second = _policy(ctx.account, "shipping")
    iam.put_workload_identity_template_attestation_policy(
        WorkloadIdentityTemplateArn=template_arn, AttestationPolicy=second)
    replaced = iam.get_workload_identity_template_attestation_policy(
        WorkloadIdentityTemplateArn=template_arn)["AttestationPolicy"]
    assert replaced == json.loads(second), f"after the put the policy read returned {replaced!r}"
    namespaces = [s["Condition"]["StringEquals"]["aws:WorkloadAttestation/aws/eks/Namespace"]
                  for s in replaced["Statement"]]
    assert namespaces == ["shipping"], f"the put merged instead of replacing: namespaces {namespaces!r}"

    iam.delete_workload_identity_template_attestation_policy(WorkloadIdentityTemplateArn=template_arn)
    assert _error(lambda: iam.get_workload_identity_template_attestation_policy(
        WorkloadIdentityTemplateArn=template_arn)) == (
        "NoSuchEntity", "This Workload Identity Template has no attestation policy attached."
    ), "a policy read after the policy delete did not report the policy absent"

    template = iam.get_workload_identity_template(WorkloadIdentityTemplateArn=template_arn)
    assert template["Name"] == template_name and template["PathPattern"] == _PATTERN, (
        f"the template changed with its policy delete: {template['Name']!r} {template['PathPattern']!r}"
    )
    assert template["TemplateId"] == template_id, "the template id changed after the policy delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
