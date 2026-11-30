"""lambda-execution-managed-policies-resolve-by-form."""

from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "lambda-execution-managed-policies-resolve-by-form"
GROUP = "managed-policies"
SERVICES = ["iam"]

#: Each policy -> its path in the AWS-owned namespace.
_POLICIES = {
    "AWSLambdaBasicExecutionRole": "/service-role/",
    "AWSLambdaVPCAccessExecutionRole": "/service-role/",
    "AWSLambdaKinesisExecutionRole": "/service-role/",
    "AWSLambdaSQSQueueExecutionRole": "/service-role/",
    "AWSLambdaDynamoDBExecutionRole": "/service-role/",
}


def _partition(ctx) -> str:
    """The caller's partition, taken from its own ARN."""
    arn = ctx.client("sts").get_caller_identity()["Arn"]
    parts = arn.split(":")
    assert len(parts) > 2 and parts[0] == "arn" and parts[1], (
        f"GetCallerIdentity returned Arn {arn!r}, from which no partition can be read"
    )
    return parts[1]


@tags(
    "axis:happy-path",
    "cap:c5",
    "concern:representation",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
    "depends:aws-managed-policy:AWSLambdaDynamoDBExecutionRole",
    "depends:aws-managed-policy:AWSLambdaKinesisExecutionRole",
    "depends:aws-managed-policy:AWSLambdaSQSQueueExecutionRole",
    "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole",
    "plane:control",
)
def run(ctx) -> None:
    """GetPolicy on each AWS managed Lambda execution-role policy, by its ARN in the caller's
    partition, returns that ARN, its /service-role/ path, an ANPA id and a vN default version whose
    GetPolicyVersion document is a policy document; the content itself is not graded.
    """
    iam = ctx.client("iam")
    partition = _partition(ctx)

    for name, path in _POLICIES.items():
        arn = f"arn:{partition}:iam::aws:policy{path}{name}"
        policy = iam.get_policy(PolicyArn=arn)["Policy"]
        assert policy["PolicyName"] == name, (
            f"GetPolicy({arn!r}) PolicyName {policy['PolicyName']!r}"
        )
        assert policy["Arn"] == arn, f"GetPolicy({arn!r}) answered for {policy['Arn']!r}"
        assert policy["Path"] == path, f"GetPolicy({arn!r}) Path {policy['Path']!r}"
        assert policy["IsAttachable"] is True, (
            f"GetPolicy({arn!r}) IsAttachable {policy['IsAttachable']!r}"
        )
        assert re.fullmatch(r"ANPA[A-Z0-9]{17}", policy["PolicyId"]), (
            f"GetPolicy({arn!r}) PolicyId {policy['PolicyId']!r}"
        )
        default_version = policy["DefaultVersionId"]
        assert re.fullmatch(r"v[1-9][0-9]*", default_version), (
            f"GetPolicy({arn!r}) DefaultVersionId {default_version!r}"
        )

        version = iam.get_policy_version(PolicyArn=arn, VersionId=default_version)["PolicyVersion"]
        assert version["VersionId"] == default_version, (
            f"GetPolicyVersion({arn!r}) answered version {version['VersionId']!r}"
        )
        assert version["IsDefaultVersion"] is True, (
            f"GetPolicyVersion({arn!r}) IsDefaultVersion {version['IsDefaultVersion']!r}"
        )
        document = version["Document"]
        assert isinstance(document, dict) and document.get("Version") == "2012-10-17", (
            f"default version of {arn!r} is not a 2012-10-17 policy document: {document!r}"
        )
        statements = document.get("Statement")
        if isinstance(statements, dict):
            statements = [statements]
        assert isinstance(statements, list) and statements, (
            f"default version of {arn!r} has no statement: {document!r}"
        )
        shapes = [
            (s.get("Effect") in ("Allow", "Deny"), "Action" in s or "NotAction" in s)
            for s in statements
        ]
        assert shapes == [(True, True)] * len(statements), (
            f"default version of {arn!r}: every statement needs an Allow/Deny Effect and an "
            f"Action, got {statements!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
