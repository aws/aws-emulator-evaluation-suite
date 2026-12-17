"""push-under-a-replication-only-template-prefix-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "push-under-a-replication-only-template-prefix-rejected"
GROUP = "repository-creation-template"
SERVICES = ["ecr", "iam"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _opened(ecr, repo: str) -> str:
    """Open an upload into ``repo``, retrying while the template's new role propagates in IAM."""
    for attempt in range(9):
        try:
            return ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException" or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Only a CREATE_ON_PUSH template creates a repository on push: an upload under a prefix whose
    template applies to REPLICATION alone is refused with RepositoryNotFoundException, while the
    same upload under a CREATE_ON_PUSH template with the same role creates the repository.
    """
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-rctp-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecr.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )
    iam.put_role_policy(RoleName=role, PolicyName="repository-creation", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["ecr:CreateRepository", "ecr:TagResource"],
            "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="repository-creation"),
        "NoSuchEntity"))

    base = ctx.unique_name("sim2real-xsvc-rctw-").lower()
    on_push, replication = f"{base}-push", f"{base}-repl"
    for prefix, applied in ((on_push, "CREATE_ON_PUSH"), (replication, "REPLICATION")):
        ecr.create_repository_creation_template(
            prefix=prefix, appliedFor=[applied], customRoleArn=role_arn,
            resourceTags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_teardown(
            lambda p=prefix: ecr.delete_repository_creation_template(prefix=p),
            "TemplateNotFoundException"))

    control, blocked = f"{on_push}/app", f"{replication}/app"
    for name in (control, blocked):
        ctx.on_cleanup(_teardown(
            lambda n=name: ecr.delete_repository(repositoryName=n, force=True),
            "RepositoryNotFoundException"))

    _opened(ecr, control)
    made = ecr.describe_repositories(repositoryNames=[control])["repositories"]
    assert [r["repositoryName"] for r in made] == [control], (
        f"the CREATE_ON_PUSH upload did not create its repository: {made!r}"
    )

    got = _refusal(lambda: ecr.initiate_layer_upload(repositoryName=blocked))
    assert got == ("RepositoryNotFoundException",
                   f"The repository with name '{blocked}' does not exist in the registry with "
                   f"id '{ctx.account}'"), (
        f"an upload under the REPLICATION-only template's prefix answered {got!r}"
    )
    got = _refusal(lambda: ecr.describe_repositories(repositoryNames=[blocked]))
    assert got == ("RepositoryNotFoundException",
                   f"The repository with name '{blocked}' does not exist in the registry with "
                   f"id '{ctx.account}'"), (
        f"after the refused upload, reading the repository answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
