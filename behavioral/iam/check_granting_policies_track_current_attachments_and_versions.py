"""granting-policies-track-current-attachments-and-versions."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "granting-policies-track-current-attachments-and-versions"
GROUP = "access-analysis"
SERVICES = ["iam"]


def _allow(action: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
    })


def _ignoring(call, *absent_codes: str):
    """Teardown running ``call``; any code outside ``absent_codes`` propagates."""

    def go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _drop_old_versions(iam, policy_arn: str) -> None:
    """Delete every non-default version so the policy itself can be deleted."""
    try:
        versions = iam.list_policy_versions(PolicyArn=policy_arn)["Versions"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    for v in versions:
        if not v["IsDefaultVersion"]:
            iam.delete_policy_version(PolicyArn=policy_arn, VersionId=v["VersionId"])


def _names_by_namespace(iam, role_arn: str) -> dict:
    """namespace -> sorted (PolicyName, PolicyType) the role's s3 and sqs listing names."""
    out: dict = {}
    marker = None
    while True:
        kwargs = {"Arn": role_arn, "ServiceNamespaces": ["s3", "sqs"]}
        if marker:
            kwargs["Marker"] = marker
        page = iam.list_policies_granting_service_access(**kwargs)
        for entry in page["PoliciesGrantingServiceAccess"]:
            out.setdefault(entry["ServiceNamespace"], []).extend(
                (p["PolicyName"], p["PolicyType"]) for p in entry["Policies"]
            )
        if not page.get("IsTruncated"):
            return {k: sorted(v) for k, v in out.items()}
        marker = page["Marker"]


def _await(ctx, read, want, what: str):
    """Poll ``read()`` until it equals ``want``; IAM changes reach readers eventually."""
    left = ctx.time_left()
    budget = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: after {budget:.0f}s the listing was {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPoliciesGrantingServiceAccess answers from a role's current policies with no other call
    between: removing an inline policy, attaching a managed one and changing its default version each show.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListPoliciesGrantingServiceAccess.html
    """
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-lpgcur-")
    inline = f"{role}-inline"
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    })
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": role}])["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned ARN {role_arn!r} for role {role!r}"
    )

    iam.put_role_policy(RoleName=role, PolicyName=inline, PolicyDocument=_allow("s3:GetObject"))
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role_policy(RoleName=role, PolicyName=inline),
                             "NoSuchEntity"))
    _await(ctx, lambda: _names_by_namespace(iam, role_arn),
           {"s3": [(inline, "INLINE")], "sqs": []}, "with only the inline s3 policy")

    iam.delete_role_policy(RoleName=role, PolicyName=inline)
    _await(ctx, lambda: _names_by_namespace(iam, role_arn),
           {"s3": [], "sqs": []}, "after the inline policy was deleted")

    managed = f"{role}-managed"
    created = iam.create_policy(PolicyName=managed, PolicyDocument=_allow("s3:ListBucket"),
                                Tags=[{"Key": "sim2real", "Value": role}])["Policy"]
    policy_arn, first_version = created["Arn"], created["DefaultVersionId"]
    ctx.on_cleanup(_ignoring(lambda: iam.delete_policy(PolicyArn=policy_arn), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _drop_old_versions(iam, policy_arn))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:policy/{re.escape(managed)}", policy_arn), (
        f"CreatePolicy returned ARN {policy_arn!r} for policy {managed!r}"
    )
    assert re.fullmatch(r"v[1-9][0-9]*", first_version), (
        f"CreatePolicy returned default version id {first_version!r}"
    )
    iam.attach_role_policy(RoleName=role, PolicyArn=policy_arn)
    ctx.on_cleanup(_ignoring(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=policy_arn),
                             "NoSuchEntity"))
    _await(ctx, lambda: _names_by_namespace(iam, role_arn),
           {"s3": [(managed, "MANAGED")], "sqs": []}, "after the s3 managed policy was attached")

    v2 = iam.create_policy_version(PolicyArn=policy_arn, PolicyDocument=_allow("sqs:ReceiveMessage"),
                                   SetAsDefault=True)["PolicyVersion"]
    assert v2["IsDefaultVersion"] is True, f"the new version should be the default, got {v2!r}"
    _await(ctx, lambda: _names_by_namespace(iam, role_arn),
           {"s3": [], "sqs": [(managed, "MANAGED")]}, "after the default version moved to sqs")

    iam.set_default_policy_version(PolicyArn=policy_arn, VersionId=first_version)
    _await(ctx, lambda: _names_by_namespace(iam, role_arn),
           {"s3": [(managed, "MANAGED")], "sqs": []}, "after the default version returned to the first")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
