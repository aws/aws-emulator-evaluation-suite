"""update-project-service-role-swap-leaves-unlisted-properties-unchanged."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-project-service-role-swap-leaves-unlisted-properties-unchanged"
GROUP = "update-semantics"
SERVICES = ["codebuild", "iam"]

_BUILDSPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - printf 'kept\\n'\n"
_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, role_name):
    for policy in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role_name, PolicyName=policy)
    iam.delete_role(RoleName=role_name)


def _service_role(ctx, iam):
    """A role CodeBuild may assume, allowed to write its own project's logs."""
    name = ctx.unique_name("sim2real-xsvc-cbrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="build-logs",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/codebuild/sim2real-*",
        }]}),
    )
    return arn


def _until_role_accepted(call, what, retry_code="InvalidInputException"):
    """CodeBuild refuses a role it cannot yet assume; retry that one refusal, at most 10 attempts."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 9:
                raise AssertionError(f"{what} kept failing: {exc.response['Error']!r}") from exc
            time.sleep(min(2.0 * 1.5**attempt, 10.0))


def _project(cb, name):
    found = cb.batch_get_projects(names=[name])["projects"]
    assert len(found) == 1, f"BatchGetProjects for {name!r} returned {len(found)} projects"
    return found[0]


def _record_without(project, *named):
    """The whole project record without lastModified and the properties an update names."""
    return {k: v for k, v in project.items() if k not in {"lastModified", *named}}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateProject naming only a replacement service role moves the project to that IAM role and
    leaves every other property of the project record as it was; a later description-only update
    keeps the new role and every other property.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/change-project-cli.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")

    first_role = _service_role(ctx, iam)
    second_role = _service_role(ctx, iam)
    assert first_role != second_role, "two roles were created with one ARN"

    name = ctx.unique_name("sim2real-xsvc-cbupd-")
    created = _until_role_accepted(
        lambda: cb.create_project(
            name=name,
            description="before any update",
            source={"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
            artifacts={"type": "NO_ARTIFACTS"},
            environment={
                "type": "LINUX_CONTAINER",
                "image": _IMAGE,
                "computeType": "BUILD_GENERAL1_SMALL",
                "privilegedMode": False,
                "environmentVariables": [
                    {"name": "STAGE", "value": "unchanged", "type": "PLAINTEXT"},
                ],
            },
            serviceRole=first_role,
            timeoutInMinutes=17,
            queuedTimeoutInMinutes=33,
            concurrentBuildLimit=1,
            logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
            tags=[{"key": "sim2real", "value": CHECK}, {"key": "purpose", "value": "update"}],
        )["project"],
        "CreateProject with a newly created service role",
    )
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))
    initial = _project(cb, name)
    assert initial["timeoutInMinutes"] == 17 and initial["queuedTimeoutInMinutes"] == 33, initial
    assert initial["concurrentBuildLimit"] == 1, initial.get("concurrentBuildLimit")
    assert initial["logsConfig"]["cloudWatchLogs"]["status"] == "DISABLED", initial["logsConfig"]
    before = _record_without(initial, "serviceRole")
    assert created["serviceRole"] == first_role, created["serviceRole"]

    swapped = _until_role_accepted(
        lambda: cb.update_project(name=name, serviceRole=second_role)["project"],
        "UpdateProject to a newly created service role",
    )
    assert swapped["serviceRole"] == second_role, swapped["serviceRole"]

    after_swap = _project(cb, name)
    assert after_swap["serviceRole"] == second_role, (
        f"the read-back service role is {after_swap['serviceRole']!r}, not the replacement"
    )
    assert after_swap["description"] == "before any update", after_swap.get("description")
    assert _record_without(after_swap, "serviceRole") == before, (
        f"a role-only update changed other properties: {_record_without(after_swap, 'serviceRole')!r}"
        f" vs {before!r}"
    )

    cb.update_project(name=name, description="after a description-only update")
    final = _project(cb, name)
    assert final["description"] == "after a description-only update", final.get("description")
    assert final["serviceRole"] == second_role, (
        f"a description-only update moved the service role to {final['serviceRole']!r}"
    )
    kept = _record_without(final, "serviceRole", "description")
    assert kept == _record_without(before, "description"), f"{kept!r} vs {before!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
