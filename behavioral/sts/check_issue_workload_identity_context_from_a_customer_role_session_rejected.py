"""issue-workload-identity-context-from-a-customer-role-session-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "issue-workload-identity-context-from-a-customer-role-session-rejected"
GROUP = "workload-identity"
SERVICES = ["sts"]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises unless the refusal is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _until_visible(call, code: str, what: str):
    """``call()``, retried with backoff while a change it depends on still answers ``code``."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise AssertionError(f"{what} kept failing with {exc.response['Error']['Code']!r}") from exc
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"{what} never succeeded")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Only AWS services issue workload identity contexts: a customer role session allowed
    sts:IssueWorkloadIdentityContext on an owned template is refused AccessDenied, before and after
    the template's attestation policy names that role, while its GetTrustBundles succeeds.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_IssueWorkloadIdentityContext.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-wicr-")
    session_name = "workload-launcher"
    owned = {"Key": "sim2real", "Value": CHECK}

    provider_arn = iam.create_workload_identity_provider(
        ProviderName=name,
        Scheme="SPIFFE",
        WorkloadIdentityDomain=f"{name.lower()}.example.net",
        ResourceScope="ACCOUNT",
        Tags=[owned],
    )["Arn"]
    ctx.on_cleanup(_teardown(
        lambda a=provider_arn: iam.delete_workload_identity_provider(WorkloadIdentityProviderArn=a),
        "NoSuchEntity",
    ))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:iam::{ctx.account}:workload-identity-provider/{re.escape(name)}", provider_arn
    ), f"the provider ARN is not this account's provider of that name; it has {provider_arn.count(':')} ':'"

    template_name = f"{name}-batch"
    template_arn = iam.create_workload_identity_template(
        Name=template_name,
        WorkloadIdentityProviderArn=provider_arn,
        PathPattern="batch/{aws:SourceAccount}",
        Tags=[owned],
    )["Arn"]
    ctx.on_cleanup(_teardown(
        lambda a=template_arn: iam.delete_workload_identity_template(WorkloadIdentityTemplateArn=a),
        "NoSuchEntity",
    ))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:iam::{ctx.account}:workload-identity-template/{re.escape(template_name)}",
        template_arn,
    ), f"the template ARN is not this account's template of that name; it has {template_arn.count(':')} ':'"

    partition = provider_arn.split(":")[1]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[owned],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(name)}", role_arn), (
        f"the role ARN is not this account's role of that name; it has {role_arn.count(':')} ':'"
    )
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sts:IssueWorkloadIdentityContext", "Resource": template_arn},
            {"Effect": "Allow", "Action": "sts:GetTrustBundles", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="launch-workloads", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="launch-workloads"), "NoSuchEntity"
    ))

    creds = _until_visible(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"],
        "AccessDenied", "assuming the new role",
    )
    session = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = _until_visible(
        lambda: session.get_caller_identity()["Arn"], "InvalidClientTokenId", "the new session's first call",
    )
    assert re.fullmatch(
        rf"arn:{partition}:sts::{ctx.account}:assumed-role/{re.escape(name)}/{session_name}", caller
    ), f"the session is not the assumed role session; its ARN has {caller.count('/')} '/'"
    denied = ("AccessDenied", f"User: {caller} is not authorized to perform: sts:IssueWorkloadIdentityContext")

    _until_visible(
        lambda: sts.get_trust_bundles(ProviderArn=provider_arn),
        "ResourceNotFoundException", "the new provider reaching STS",
    )
    # The role policy has reached the session once its GetTrustBundles statement takes effect.
    bundles = _until_visible(
        lambda: session.get_trust_bundles(ProviderArn=provider_arn)["TrustBundles"],
        "AccessDenied", "the session's GetTrustBundles",
    )
    assert len(bundles) == 1, f"the owned provider served {len(bundles)} trust bundles"

    def issue():
        return session.issue_workload_identity_context(
            WorkloadIdentityTemplateArn=template_arn, TargetRoleArn=role_arn, AttestationDocument="{}",
        )

    got = _refusal(issue)
    assert got == denied, f"with the template as created, the call answered {got[0]!r}: {got[1]!r}"

    attestation = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": role_arn},
            "Action": "sts:IssueWorkloadIdentityContext",
        }],
    }
    iam.put_workload_identity_template_attestation_policy(
        WorkloadIdentityTemplateArn=template_arn, AttestationPolicy=json.dumps(attestation),
    )
    held = iam.get_workload_identity_template_attestation_policy(WorkloadIdentityTemplateArn=template_arn)
    assert held["AttestationPolicy"] == attestation, (
        f"the template holds an attestation policy with keys {sorted(held['AttestationPolicy'])!r}, "
        "not the one put"
    )

    got = _refusal(issue)
    assert got == denied, f"with the attestation policy naming the role, the call answered {got[0]!r}: {got[1]!r}"

    again = session.get_trust_bundles(ProviderArn=provider_arn)["TrustBundles"]
    assert len(again) == 1, f"after the refusals the session read {len(again)} trust bundles"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
