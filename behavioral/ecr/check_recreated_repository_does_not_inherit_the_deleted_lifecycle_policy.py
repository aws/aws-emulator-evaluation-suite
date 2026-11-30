"""recreated-repository-does-not-inherit-the-deleted-lifecycle-policy."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recreated-repository-does-not-inherit-the-deleted-lifecycle-policy"
GROUP = "omission"
SERVICES = ["ecr"]

_TAGS = [{"Key": "sim2real", "Value": "ecracc"}, {"Key": "sim2real:managed", "Value": "true"}]

_KEEP_TEN = {"rules": [{"rulePriority": 1, "description": "Keep only the last 10 images",
                        "selection": {"tagStatus": "any", "countType": "imageCountMoreThan",
                                      "countNumber": 10},
                        "action": {"type": "expire"}}]}
_KEEP_FIVE = {"rules": [{"rulePriority": 1, "description": "Keep only the last 5 images",
                         "selection": {"tagStatus": "any", "countType": "imageCountMoreThan",
                                       "countNumber": 5},
                         "action": {"type": "expire"}}]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle policy dies with its repository: once deleted, GetLifecyclePolicy names the missing
    repository, and a repository recreated under the same name has no policy until one is put on it.
    """
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecracc-repo-")
    _create_repo(ctx, ecr, name)
    ecr.put_lifecycle_policy(repositoryName=name, lifecyclePolicyText=json.dumps(_KEEP_TEN))
    stored = json.loads(ecr.get_lifecycle_policy(repositoryName=name)["lifecyclePolicyText"])
    assert stored == _KEEP_TEN, f"the positive control stored {stored!r}, put {_KEEP_TEN!r}"

    deleted = ecr.delete_repository(repositoryName=name)["repository"]
    assert deleted["repositoryName"] == name, f"DeleteRepository answered for {deleted!r}"
    gone = _error(lambda: ecr.get_lifecycle_policy(repositoryName=name))
    assert gone == ("RepositoryNotFoundException",
                    f"The repository with name '{name}' does not exist in the registry with id "
                    f"'{ctx.account}'"), (
        f"GetLifecyclePolicy on the deleted repository answered {gone!r}")

    _create_repo(ctx, ecr, name)
    fresh = _error(lambda: ecr.get_lifecycle_policy(repositoryName=name))
    assert fresh == ("LifecyclePolicyNotFoundException",
                     f"Lifecycle policy does not exist for the repository with name '{name}' in the "
                     f"registry with id '{ctx.account}'"), (
        f"the recreated repository must carry no lifecycle policy; GetLifecyclePolicy answered "
        f"{fresh!r}")

    ecr.put_lifecycle_policy(repositoryName=name, lifecyclePolicyText=json.dumps(_KEEP_FIVE))
    now = json.loads(ecr.get_lifecycle_policy(repositoryName=name)["lifecyclePolicyText"])
    assert now == _KEEP_FIVE, f"the recreated repository stored {now!r}, put {_KEEP_FIVE!r}"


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
