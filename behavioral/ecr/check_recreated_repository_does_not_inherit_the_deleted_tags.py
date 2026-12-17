"""recreated-repository-does-not-inherit-the-deleted-tags."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recreated-repository-does-not-inherit-the-deleted-tags"
GROUP = "tagging"
SERVICES = ["ecr"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags_until(ecr, arn: str, want: dict, budget_s: float = 30.0) -> dict:
    """Poll ListTagsForResource until it equals ``want``; raise with the last read otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        have = {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}
        if have == want or time.monotonic() > deadline:
            assert have == want, f"tags read {have!r}, expected {want!r}"
            return have
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeleteRepository with no registryId deletes from the caller's registry and drops the tags;
    a repository recreated under the same name holds only the tags its own create set.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/ecr-using-tags.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-retag-").lower()
    first = ecr.create_repository(
        repositoryName=repo,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "team", "Value": "alpha"}],
    )["repository"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))
    arn = first["repositoryArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:ecr:{re.escape(ctx.region)}:{ctx.account}:repository/{re.escape(repo)}", arn
    ), f"repositoryArn {arn!r} does not name this repository"
    ecr.tag_resource(resourceArn=arn, tags=[{"Key": "stage", "Value": "one"}])
    _tags_until(ecr, arn, {"sim2real": CHECK, "team": "alpha", "stage": "one"})

    gone = ecr.delete_repository(repositoryName=repo)["repository"]
    assert (gone["registryId"], gone["repositoryName"], gone["repositoryArn"]) == (
        ctx.account, repo, arn
    ), (
        f"DeleteRepository answered repositoryName {gone.get('repositoryName')!r} and a "
        f"registryId/ARN {'matching' if gone.get('repositoryArn') == arn else 'not matching'} "
        "the repository it was asked to delete"
    )

    missing = f"The repository with name '{repo}' does not exist in the registry with id '{ctx.account}'"
    got = _refusal(lambda: ecr.describe_repositories(repositoryNames=[repo]))
    assert got == ("RepositoryNotFoundException", missing), f"describing the deleted repository gave {got!r}"
    got = _refusal(lambda: ecr.tag_resource(resourceArn=arn, tags=[{"Key": "late", "Value": "x"}]))
    assert got == ("RepositoryNotFoundException", missing), f"tagging the deleted repository gave {got!r}"

    second = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))
    assert second["repositoryArn"] == arn, (
        f"the recreated repository's ARN {second['repositoryArn']!r} differs from the first's"
    )
    _tags_until(ecr, arn, {"sim2real": CHECK})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
