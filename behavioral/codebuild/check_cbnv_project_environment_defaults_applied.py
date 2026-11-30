"""cbnv-project-environment-defaults-applied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-project-environment-defaults-applied"
GROUP = "representation"
SERVICES = ["codebuild"]

#: A small, inexpensive AL2 managed image; its identity is incidental to the defaults under test.
_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

#: Retry window for a freshly created role to become assumable by CodeBuild. Real AWS only: an
#: emulator has no propagation delay, so a refusal there is the answer, not a race.
_ROLE_DEADLINE_S = 90


def _delete_role(iam, role_name: str) -> None:
    for pname in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
        iam.delete_role_policy(RoleName=role_name, PolicyName=pname)
    iam.delete_role(RoleName=role_name)


def _service_role(ctx) -> str:
    """A CodeBuild-assumable service role; its cleanup is registered before anything else uses it."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-cbnv-role-")
    arn = iam.create_role(
        RoleName=role_name,
        Path="/sim2real/",
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="cbnv-logs",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Resource": "*",
                           "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                      "logs:PutLogEvents"]}],
        }),
    )
    return arn


def _create_project(ctx, name: str, role: str) -> dict:
    """CreateProject with a CODEPIPELINE source/artifacts pair and no buildspec, retrying ONLY the
    fresh-role refusal, bounded; cleanup registered on success.
    """
    cb = ctx.client("codebuild")
    # The fresh role propagates on its own clock; a target that accepts it at once never retries.
    deadline = time.monotonic() + _ROLE_DEADLINE_S
    while True:
        try:
            project = cb.create_project(
                name=name,
                source={"type": "CODEPIPELINE"},
                artifacts={"type": "CODEPIPELINE"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL"},
                serviceRole=role,
            )["project"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidInputException" and "sts:AssumeRole" in err["Message"]
                    and time.monotonic() < deadline):
                time.sleep(3)
                continue
            raise
    ctx.on_cleanup(lambda: cb.delete_project(name=name))
    return project


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CODEPIPELINE source/artifacts project needs no buildspec and reports the same environment,
    timeout, cache, badge, visibility and key defaults as a NO_SOURCE project -- plus an artifacts
    name CodeBuild derives from the project's own name.
    """
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    name = ctx.unique_name("sim2real-cbnv-dflt-")
    _create_project(ctx, name, role)
    proj = cb.batch_get_projects(names=[name])["projects"][0]

    env = proj["environment"]
    assert (env["type"], env["image"], env["computeType"]) == (
        "LINUX_CONTAINER", _IMAGE, "BUILD_GENERAL1_SMALL"), (
        f"declared environment came back as {env!r}"
    )
    assert env.get("privilegedMode") is False, f"privilegedMode={env.get('privilegedMode')!r}"
    assert env.get("imagePullCredentialsType") == "CODEBUILD", (
        f"imagePullCredentialsType={env.get('imagePullCredentialsType')!r}, expected CODEBUILD"
    )
    assert env.get("environmentVariables") == [], (
        f"environmentVariables={env.get('environmentVariables')!r}, expected []"
    )
    assert proj.get("timeoutInMinutes") == 60, f"timeoutInMinutes={proj.get('timeoutInMinutes')!r}"
    assert proj.get("queuedTimeoutInMinutes") == 480, (
        f"queuedTimeoutInMinutes={proj.get('queuedTimeoutInMinutes')!r}, expected 480"
    )
    assert proj.get("encryptionKey", "").endswith(":alias/aws/s3"), (
        f"encryptionKey={proj.get('encryptionKey')!r}, expected the aws/s3 managed-key alias"
    )
    assert proj.get("badge") == {"badgeEnabled": False}, f"badge={proj.get('badge')!r}"
    assert proj.get("projectVisibility") == "PRIVATE", (
        f"projectVisibility={proj.get('projectVisibility')!r}, expected PRIVATE"
    )
    assert proj.get("cache") == {"type": "NO_CACHE"}, f"cache={proj.get('cache')!r}"
    assert proj["created"] == proj["lastModified"], (
        f"a never-updated project reports created={proj['created']!r} "
        f"lastModified={proj['lastModified']!r}"
    )

    # CODEPIPELINE is the one source type CreateProject accepts with no buildspec at all;
    # NO_SOURCE rejects the same omission.
    assert proj.get("source") == {"type": "CODEPIPELINE", "insecureSsl": False}, (
        f"source={proj.get('source')!r}, expected only the type and the insecureSsl default"
    )
    assert proj.get("artifacts") == {
        "type": "CODEPIPELINE", "name": name, "packaging": "NONE", "encryptionDisabled": False,
    }, (
        f"artifacts={proj.get('artifacts')!r}, expected a name CodeBuild derived from the "
        f"project name {name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
