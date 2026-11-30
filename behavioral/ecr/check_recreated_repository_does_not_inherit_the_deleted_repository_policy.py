"""recreated-repository-does-not-inherit-the-deleted-repository-policy."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recreated-repository-does-not-inherit-the-deleted-repository-policy"
GROUP = "omission"
SERVICES = ["ecr"]

_TAGS = [{"Key": "sim2real", "Value": "ecracc"}, {"Key": "sim2real:managed", "Value": "true"}]
_PULL_ACTIONS = ("ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage",
                 "ecr:GetDownloadUrlForLayer")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A repository policy is bound to the repository, not its name: a repository recreated under a
    deleted one's name grants nothing until a policy is set again, so a pull grant must be re-applied.
    """
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecracc-repo-")
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountPull", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": list(_PULL_ACTIONS)}]}

    _create_repo(ctx, ecr, name)
    ecr.set_repository_policy(repositoryName=name, policyText=json.dumps(policy))
    stmts = json.loads(ecr.get_repository_policy(repositoryName=name)["policyText"])["Statement"]
    assert [(s["Sid"], s["Effect"], sorted(s["Action"])) for s in stmts] == [
        ("AccountPull", "Allow", sorted(_PULL_ACTIONS))], (
        f"the positive control stored statements {stmts!r}")

    deleted = ecr.delete_repository(repositoryName=name)["repository"]
    assert deleted["repositoryName"] == name, f"DeleteRepository answered for {deleted!r}"
    gone = _error(lambda: ecr.get_repository_policy(repositoryName=name))
    assert gone == ("RepositoryNotFoundException",
                    f"The repository with name '{name}' does not exist in the registry with id "
                    f"'{ctx.account}'"), (
        f"GetRepositoryPolicy on the deleted repository answered {gone!r}")

    _create_repo(ctx, ecr, name)
    absent = (f"Repository policy does not exist for the repository with name '{name}' in the "
              f"registry with id '{ctx.account}'")
    fresh = _error(lambda: ecr.get_repository_policy(repositoryName=name))
    assert fresh == ("RepositoryPolicyNotFoundException", absent), (
        f"the recreated repository must carry no policy; GetRepositoryPolicy answered {fresh!r}")
    undo = _error(lambda: ecr.delete_repository_policy(repositoryName=name))
    assert undo == ("RepositoryPolicyNotFoundException", absent), (
        f"DeleteRepositoryPolicy on the recreated repository answered {undo!r}")

    ecr.set_repository_policy(repositoryName=name, policyText=json.dumps(policy))
    again = json.loads(ecr.get_repository_policy(repositoryName=name)["policyText"])["Statement"]
    assert [s["Sid"] for s in again] == ["AccountPull"], (
        f"the policy set on the recreated repository reads back {again!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a success fails the check."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; it must be refused")


def _create_repo(ctx, ecr, name: str) -> None:
    """A tagged repository under ``name``; force-deleted on cleanup, where a failed delete raises."""
    ecr.create_repository(repositoryName=name, tags=list(_TAGS))

    def _drop() -> None:
        try:
            ecr.delete_repository(repositoryName=name, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
                raise

    ctx.on_cleanup(_drop)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
