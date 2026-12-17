"""malformed-encryption-key-rejected-while-the-alias-form-is-accepted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "malformed-encryption-key-rejected-while-the-alias-form-is-accepted"
GROUP = "artifact-encryption"
SERVICES = ["codebuild", "kms"]

_LABEL = "codebuild-malformed-key"
_IMAGE = "aws/codebuild/standard:7.0"
_SPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo keyed\n"


def _guard(undo, *gone_codes: str):
    """Wrap a delete so only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _retire_key(kms, key_id: str) -> None:
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    if state != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _project_args(name: str, role_arn: str, key: str) -> dict:
    return {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _SPEC},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "encryptionKey": key,
        "tags": [{"key": "sim2real", "value": _LABEL}],
    }


def _create(ctx, cb, args: dict) -> dict:
    """CreateProject, waiting out IAM propagation of the new service role."""
    for attempt in range(10):
        try:
            project = cb.create_project(**args)["project"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "assume" not in err["Message"].lower() \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_guard(lambda n=args["name"]: cb.delete_project(name=n),
                          "ResourceNotFoundException"))
    return project


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateProject refuses an alias name sent without its alias/ prefix as encryptionKey with
    InvalidInputException and creates nothing; the same name with alias/<name> is created.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_CreateProject.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    key = kms.create_key(
        Description="sim2real codebuild project key",
        Tags=[{"TagKey": "sim2real", "TagValue": _LABEL}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))
    alias = ctx.unique_name("alias/sim2real-xsvc-cbbad-")
    kms.create_alias(AliasName=alias, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(_guard(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-cbbad-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    control = _create(ctx, cb, _project_args(
        ctx.unique_name("sim2real-xsvc-cbbad-ctl-"), role_arn, key["Arn"]))
    assert control["encryptionKey"] == key["Arn"], (
        f"a key ARN should be stored as given, got {control['encryptionKey']!r}"
    )

    name = ctx.unique_name("sim2real-xsvc-cbbad-proj-")
    # The alias name without its alias/ prefix is neither a key ARN, a key id nor alias/<name>.
    args = _project_args(name, role_arn, alias.split("/", 1)[1])
    try:
        accepted = cb.create_project(**args)["project"]
        ctx.on_cleanup(_guard(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))
        raise AssertionError(f"an unprefixed alias was accepted as {accepted['encryptionKey']!r}")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == ("InvalidInputException", "Invalid encryption key"), (
        f"an unprefixed alias as encryptionKey answered {got!r}"
    )
    missing = cb.batch_get_projects(names=[name])
    assert (missing["projects"], missing["projectsNotFound"]) == ([], [name]), (
        f"the refused project must not exist; BatchGetProjects returned {missing!r}"
    )

    args["encryptionKey"] = alias
    created = _create(ctx, cb, args)
    alias_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:{alias}"
    assert (created["name"], created["encryptionKey"]) == (name, alias_arn), (
        f"the alias form under the refused name should be created with the alias ARN, "
        f"got {(created['name'], created['encryptionKey'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
