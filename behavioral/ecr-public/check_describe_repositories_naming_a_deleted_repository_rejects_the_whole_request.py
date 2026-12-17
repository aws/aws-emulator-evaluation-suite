"""describe-repositories-naming-a-deleted-repository-rejects-the-whole-request."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-repositories-naming-a-deleted-repository-rejects-the-whole-request"
GROUP = "repository-lifecycle"
SERVICES = ["ecr-public"]


def _drop_repository(ecr, name):
    """Force-delete one public repository; only its own not-found code means it is already gone."""
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _refusal(call):
    """Run a call that must be refused and return its (code, message); a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _make(ctx, ecr, name):
    """Create a tagged public repository and register its delete."""
    repo = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(lambda n=name: _drop_repository(ecr, n))
    return repo


def _shown(refusal, registry):
    """A refusal for failure text, with the registry id masked."""
    code, message = refusal
    return code, (message or "").replace(registry, "<registry>")


def _names(answer):
    return sorted(r["repositoryName"] for r in answer["repositories"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeRepositories naming a deleted repository beside a live one is refused as a whole.

    The refusal names the deleted repository in either list order, no partial list is returned,
    and recreating the name makes the same two-name request succeed again.
    """
    ecr = ctx.client("ecr-public")
    kept = ctx.unique_name("sim2real-kept-")
    doomed = ctx.unique_name("sim2real-doomed-")
    kept_repo = _make(ctx, ecr, kept)
    doomed_arn = _make(ctx, ecr, doomed)["repositoryArn"]

    both = ecr.describe_repositories(repositoryNames=[kept, doomed])
    assert _names(both) == sorted([kept, doomed]), f"control: want both repositories, got {_names(both)!r}"

    registry = kept_repo["registryId"]
    assert re.fullmatch(r"\d{12}", registry), "CreateRepository should return a 12-digit registryId"

    ecr.delete_repository(repositoryName=doomed)
    missing = f"The repository with name '{doomed}' does not exist in the registry with id '{registry}'"

    for order in ([kept, doomed], [doomed, kept]):
        got = _refusal(lambda o=order: ecr.describe_repositories(repositoryNames=o))
        assert got == ("RepositoryNotFoundException", missing), (
            f"names {order!r}: want RepositoryNotFoundException naming only {doomed!r}, got {_shown(got, registry)!r}"
        )

    alone = ecr.describe_repositories(repositoryNames=[kept])["repositories"]
    assert [r["repositoryArn"] for r in alone] == [kept_repo["repositoryArn"]], (
        f"the live repository alone should still describe as created, got {_names({'repositories': alone})!r}"
    )

    got = _refusal(lambda: ecr.list_tags_for_resource(resourceArn=doomed_arn))
    assert got == ("RepositoryNotFoundException", missing), (
        f"ListTagsForResource on the deleted repository: want the same refusal, got {_shown(got, registry)!r}"
    )

    _make(ctx, ecr, doomed)
    again = ecr.describe_repositories(repositoryNames=[kept, doomed])
    assert _names(again) == sorted([kept, doomed]), (
        f"after recreating {doomed!r} the two-name request should succeed, got {_names(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
