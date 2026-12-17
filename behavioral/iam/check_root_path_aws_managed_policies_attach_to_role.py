"""root-path-aws-managed-policies-attach-to-role."""

from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "root-path-aws-managed-policies-attach-to-role"
GROUP = "attach_detach"
SERVICES = ["iam"]

ROOT_PATH_POLICIES = (
    "IAMUserChangePassword",
    "IAMSelfManageServiceSpecificCredentials",
    "AmazonSSMReadOnlyAccess",
    "AmazonVPCCrossAccountNetworkInterfaceOperations",
)
VERSION_ID = re.compile(r"^v[1-9][0-9]*$")


def _gone_ok(undo, *codes):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _attached_pairs(iam, role):
    """Every (PolicyName, PolicyArn) attached to ``role``, across all pages."""
    found = set()
    for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=role):
        for item in page["AttachedPolicies"]:
            found.add((item["PolicyName"], item["PolicyArn"]))
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Four narrow root-path AWS managed policies read back as attachable at Path '/' with a
    default version, attach to one role, and list back as exactly that set.

    Reference: https://docs.aws.amazon.com/aws-managed-policy/latest/reference/IAMUserChangePassword.html
    Reference: https://docs.aws.amazon.com/aws-managed-policy/latest/reference/IAMSelfManageServiceSpecificCredentials.html
    Reference: https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMReadOnlyAccess.html
    Reference: https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonVPCCrossAccountNetworkInterfaceOperations.html
    """
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-rootmp-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    created = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = created["Arn"].split(":")[1]
    arns = {name: f"arn:{partition}:iam::aws:policy/{name}" for name in ROOT_PATH_POLICIES}

    for name, arn in arns.items():
        policy = iam.get_policy(PolicyArn=arn)["Policy"]
        assert policy["PolicyName"] == name, f"GetPolicy({arn}) PolicyName {policy['PolicyName']!r}"
        assert policy["Arn"] == arn, f"GetPolicy({arn}) Arn {policy['Arn']!r}"
        assert policy["Path"] == "/", f"{name} Path {policy['Path']!r}, expected '/'"
        assert policy["IsAttachable"] is True, f"{name} IsAttachable {policy['IsAttachable']!r}"
        default = policy["DefaultVersionId"]
        assert VERSION_ID.match(default), f"{name} DefaultVersionId {default!r} is not v<N>"
        version = iam.get_policy_version(PolicyArn=arn, VersionId=default)["PolicyVersion"]
        assert version["VersionId"] == default and version["IsDefaultVersion"] is True, (
            f"{name} version {default!r} read back as {version['VersionId']!r}, "
            f"IsDefaultVersion {version['IsDefaultVersion']!r}"
        )

    assert _attached_pairs(iam, role) == set(), "a new role already lists attached policies"
    for arn in arns.values():
        iam.attach_role_policy(RoleName=role, PolicyArn=arn)
        ctx.on_cleanup(
            _gone_ok(
                lambda a=arn: iam.detach_role_policy(RoleName=role, PolicyArn=a), "NoSuchEntity"
            )
        )
    expected = {(name, arn) for name, arn in arns.items()}
    listed = _attached_pairs(iam, role)
    assert listed == expected, f"ListAttachedRolePolicies gave {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
