"""create-workload-identity-template-malformed-attestation-policy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workload-identity-template-malformed-attestation-policy-rejected"
GROUP = "workload-identity"
SERVICES = ["iam"]

_PATTERN = "{aws:WorkloadAttestation/aws/eks/Namespace}/{aws:WorkloadAttestation/aws/eks/ServiceAccount}"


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateWorkloadIdentityTemplate refuses an AttestationPolicy with no Statement and creates
    nothing; the same create with a well-formed policy then succeeds under the same name.
    """
    iam = ctx.client("iam")
    provider_name = ctx.unique_name("sim2real-wipm-")
    template_name = ctx.unique_name("sim2real-witm-")
    template_arn = f"arn:aws:iam::{ctx.account}:workload-identity-template/{template_name}"

    provider_arn = iam.create_workload_identity_provider(
        ProviderName=provider_name, Scheme="NONE", ResourceScope="ACCOUNT",
        Tags=[{"Key": "sim2real", "Value": "witm"}],
    )["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_provider(iam, provider_arn, 120.0), "NoSuchEntity"))

    # Registered before the refused create, so an unexpected acceptance is still deleted.
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_workload_identity_template(WorkloadIdentityTemplateArn=template_arn), "NoSuchEntity"))

    def create(policy: str):
        return iam.create_workload_identity_template(
            Name=template_name, ResourceScope="ACCOUNT", WorkloadIdentityProviderArn=provider_arn,
            PathPattern=_PATTERN, AttestationPolicy=policy,
        )

    refused = _error(lambda: create(json.dumps({"Version": "2012-10-17"})))
    assert refused == ("InvalidInput", "Invalid AttestationPolicy: Policy has no statements."), (
        f"an attestation policy with no Statement was refused with {refused!r}"
    )

    absent = _error(lambda: iam.get_workload_identity_template(WorkloadIdentityTemplateArn=template_arn))
    assert absent == ("NoSuchEntity", f"The Workload Identity Template with name {template_name} cannot be found."), (
        f"after the refused create the template read returned {absent!r}"
    )

    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "pods.eks.amazonaws.com"},
            "Action": "sts:IssueWorkloadIdentityContext",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    })
    created = create(policy)
    assert created["Arn"] == template_arn, f"the control create returned ARN of unexpected form {created['Arn']!r}"
    stored = iam.get_workload_identity_template_attestation_policy(WorkloadIdentityTemplateArn=template_arn)
    assert stored["AttestationPolicy"] == json.loads(policy), (
        f"the control's policy read back as {stored['AttestationPolicy']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
