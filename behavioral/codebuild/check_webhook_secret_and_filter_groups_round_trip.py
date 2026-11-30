"""webhook-secret-and-filter-groups-round-trip."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "webhook-secret-and-filter-groups-round-trip"
GROUP = "representation"
SERVICES = ["codebuild"]


# sweep:never — it overwrites the account's GitHub source credential, so it contacts a third-party identity provider or repository the run does not own
@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "resource:account-singleton:codebuild-source-credentials", "sweep:never")
def run(ctx) -> None:
    """Webhook filterGroups (with a unicode HEAD_REF pattern) round-trip via Create/UpdateWebhook.
    The secret is returned only by CreateWebhook: never by UpdateWebhook(rotateSecret=False) or
    BatchGetProjects.
    """
    codebuild = ctx.client("codebuild")
    role_arn = _create_codebuild_role(ctx)
    project = _create_minimal_project(
        ctx,
        role_arn,
        source={"type": "GITHUB", "location": "https://github.com/aws/aws-sdk-python.git"},
    )

    # UpdateWebhook requires GitHub source credentials on the account even for a manual
    # webhook; a placeholder PAT satisfies it without a real GitHub connection.
    credential_id = codebuild.import_source_credentials(
        serverType="GITHUB",
        authType="PERSONAL_ACCESS_TOKEN",
        token="sim2real-placeholder-token-0000000000000000",
        shouldOverwrite=True,
    )["arn"]
    ctx.on_cleanup(lambda: codebuild.delete_source_credentials(arn=credential_id))

    filter_groups = [
        [
            {"type": "EVENT", "pattern": "PUSH,PULL_REQUEST_CREATED", "excludeMatchedPattern": False},
            {"type": "HEAD_REF", "pattern": "^refs/heads/功能-.*$", "excludeMatchedPattern": False},
        ]
    ]

    created = codebuild.create_webhook(
        projectName=project, manualCreation=True, filterGroups=filter_groups
    )["webhook"]
    ctx.on_cleanup(lambda: codebuild.delete_webhook(projectName=project))

    assert created["filterGroups"] == filter_groups, (
        f"CreateWebhook echo mismatch: {created['filterGroups']!r} != {filter_groups!r}"
    )
    original_secret = created["secret"]
    assert original_secret, "CreateWebhook did not return a webhook secret"

    read_after_create = codebuild.batch_get_projects(names=[project])["projects"][0]["webhook"]
    assert read_after_create["filterGroups"] == filter_groups, (
        f"BatchGetProjects filterGroups mismatch after create: "
        f"{read_after_create['filterGroups']!r} != {filter_groups!r}"
    )
    assert "secret" not in read_after_create, (
        f"BatchGetProjects leaked the webhook secret: {read_after_create!r}"
    )

    updated = codebuild.update_webhook(
        projectName=project, filterGroups=filter_groups, rotateSecret=False
    )["webhook"]
    assert updated["filterGroups"] == filter_groups, (
        f"UpdateWebhook echo mismatch: {updated['filterGroups']!r} != {filter_groups!r}"
    )
    assert "secret" not in updated, (
        f"UpdateWebhook with rotateSecret=False leaked a secret field: {updated!r}"
    )

    read_after_update = codebuild.batch_get_projects(names=[project])["projects"][0]["webhook"]
    assert read_after_update["filterGroups"] == filter_groups, (
        f"BatchGetProjects filterGroups mismatch after update: "
        f"{read_after_update['filterGroups']!r} != {filter_groups!r}"
    )
    assert "secret" not in read_after_update, (
        f"BatchGetProjects leaked the webhook secret after update: {read_after_update!r}"
    )


_ROLE_TRUST_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _create_codebuild_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-cb-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_ROLE_TRUST_POLICY),
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    inline_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": "*",
            }
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="sim2real-cb-inline", PolicyDocument=json.dumps(inline_policy)
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="sim2real-cb-inline"))
    return role_arn


def _create_minimal_project(ctx, role_arn: str, source: dict) -> str:
    codebuild = ctx.client("codebuild")
    name = ctx.unique_name("sim2real-cb-proj-")
    deadline = time.monotonic() + 90.0
    while True:
        try:
            codebuild.create_project(
                name=name,
                source=source,
                artifacts={"type": "NO_ARTIFACTS"},
                environment={
                    "type": "LINUX_CONTAINER",
                    "image": "aws/codebuild/standard:7.0",
                    "computeType": "BUILD_GENERAL1_SMALL",
                },
                serviceRole=role_arn,
                tags=[{"key": "sim2real-check", "value": CHECK}],
            )
            break
        except ClientError as e:
            if e.response["Error"]["Code"] == "InvalidInputException" and time.monotonic() < deadline:
                time.sleep(3.0)
                continue
            raise
    ctx.on_cleanup(lambda: codebuild.delete_project(name=name))
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
