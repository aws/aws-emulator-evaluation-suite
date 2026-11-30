"""create-experiment-template-reused-token-rejects-a-changed-body."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-experiment-template-reused-token-rejects-a-changed-body"
GROUP = "template"
SERVICES = ["fis", "iam"]

_TAG_KEY = "sim2real-fis-token-reuse-run"
_ACTIONS = {"wait": {"actionId": "aws:fis:wait", "parameters": {"duration": "PT1M"}}}
_STOP_CONDITIONS = [{"source": "none"}]


def _teardown(undo, *not_found: str):
    """Cleanup running undo(); only the resource's own not_found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def expect_error(fn, code, message):
    got_code, got_message = _error(fn)
    assert got_code == code, f"expected {code}, got {got_code}: {got_message!r}"
    assert got_message == message, f"expected message {message!r}, got {got_message!r}"


def _create_role(ctx):
    """An IAM role trusted by fis.amazonaws.com with no permissions, as the template's roleArn."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-fis-role-")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "fis.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust_policy),
        Path="/sim2real/",
    )["Role"]["Arn"]

    def _delete_role():
        for policy_name in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_teardown(_delete_role, "NoSuchEntity"))
    # The template only waits and is never started, so the role carries no permission policy.
    return role_arn


def _create_template(ctx, fis, role_arn, token, description, run_tag, *, tries=12, delay_s=4.0):
    """CreateExperimentTemplate with clientToken, retrying past IAM trust propagation lag."""
    kwargs = dict(
        clientToken=token,
        description=description,
        roleArn=role_arn,
        stopConditions=_STOP_CONDITIONS,
        targets={},
        actions=_ACTIONS,
        tags={_TAG_KEY: run_tag},
    )
    last_exc = None
    for _ in range(tries):
        try:
            template = fis.create_experiment_template(**kwargs)["experimentTemplate"]
            ctx.on_cleanup(
                _teardown(lambda t=template: fis.delete_experiment_template(id=t["id"]),
                          "ResourceNotFoundException")
            )
            return template
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            msg = str(exc)
            if code in ("ResourceNotFoundException", "AccessDeniedException") or (
                code == "ValidationException" and "assume role" in msg.lower()
            ):
                last_exc = exc
                time.sleep(delay_s)
                continue
            raise
    raise last_exc


def _matching_templates(fis, run_tag):
    pages = fis.get_paginator("list_experiment_templates").paginate()
    return [
        t
        for page in pages
        for t in page["experimentTemplates"]
        if t.get("tags", {}).get(_TAG_KEY) == run_tag
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateExperimentTemplate clientToken reused with the unchanged body still dedups, but
    reused with a changed description is rejected with ConflictException naming the token,
    leaving the original template's description and the tag-scoped listing untouched."""
    fis = ctx.client("fis")
    role_arn = _create_role(ctx)
    run_tag = ctx.unique_name("sim2real-fis-token-reuse-")
    token = ctx.unique_name("sim2real-fis-token-")
    original_description = "another check original body"
    changed_description = "another check changed body"

    original = _create_template(ctx, fis, role_arn, token, original_description, run_tag)

    # Positive control: same token, same body still dedups to the original template.
    repeated = _create_template(ctx, fis, role_arn, token, original_description, run_tag)
    assert repeated["id"] == original["id"], f"{repeated['id']!r} != {original['id']!r}"
    assert repeated["creationTime"] == original["creationTime"], (
        f"{repeated['creationTime']!r} != {original['creationTime']!r}"
    )

    conflict = ("ConflictException", f"clientToken {token} is not assigned to this resource.")
    expect_error(
        lambda: fis.create_experiment_template(
            clientToken=token,
            description=changed_description,
            roleArn=role_arn,
            stopConditions=_STOP_CONDITIONS,
            targets={},
            actions=_ACTIONS,
            tags={_TAG_KEY: run_tag},
        ),
        *conflict,
    )

    reread = fis.get_experiment_template(id=original["id"])["experimentTemplate"]
    assert reread["description"] == original_description, (
        f"expected the original description {original_description!r} to survive the rejected "
        f"reuse, got {reread['description']!r}"
    )

    matches = _matching_templates(fis, run_tag)
    assert [t["id"] for t in matches] == [original["id"]], (
        f"expected only the original template {original['id']!r} under this run's tag, "
        f"got {[t['id'] for t in matches]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
