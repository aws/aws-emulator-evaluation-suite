"""describe-images-refuses-a-page-token-minted-by-another-listing."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-images-refuses-a-page-token-minted-by-another-listing"
GROUP = "pagination"
SERVICES = ["ecr-public"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo`` and raises on anything but the named not-found codes."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A live nextToken that DescribeRepositories issued is refused by DescribeImages as invalid,
    while the same token still continues the repository listing it came from.
    """
    ecr = ctx.client("ecr-public")
    empty_repo = ctx.unique_name("sim2real-behav-ecrpub-imgtok-")
    second_repo = ctx.unique_name("sim2real-behav-ecrpub-imgtok-peer-")
    for name in (empty_repo, second_repo):
        ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(
            _teardown(lambda n=name: ecr.delete_repository(repositoryName=n),
                      "RepositoryNotFoundException")
        )

    # Two repositories exist, so a one-item page of the registry always has a successor.
    first = ecr.describe_repositories(maxResults=1)
    token = first.get("nextToken")
    assert isinstance(token, str) and token, (
        f"a one-item repository page with at least two repositories carried nextToken {token!r}"
    )
    assert len(first["repositories"]) == 1, (
        f"maxResults=1 returned {len(first['repositories'])} repositories"
    )

    control = ecr.describe_images(repositoryName=empty_repo, maxResults=1)
    assert control["imageDetails"] == [] and "nextToken" not in control, (
        f"an empty repository's one-item image page was {control!r}"
    )

    code, message = _refusal(
        lambda: ecr.describe_images(repositoryName=empty_repo, maxResults=1, nextToken=token)
    )
    expected = (
        "InvalidParameterException",
        "Invalid parameter at 'NextToken' failed to satisfy constraint: "
        "'Invalid next token provided'",
    )
    assert (code, message) == expected, (
        f"DescribeImages with a repository-listing token answered {(code, message)!r}"
    )

    # The refused token was valid for its own listing: it continues there with a new item.
    following = ecr.describe_repositories(maxResults=1, nextToken=token)
    assert len(following["repositories"]) == 1, (
        f"the repository listing continued with {len(following['repositories'])} repositories"
    )
    first_name = first["repositories"][0]["repositoryName"]
    next_name = following["repositories"][0]["repositoryName"]
    assert next_name != first_name, (
        f"the second repository page repeated the first page's repository {first_name!r}"
    )

    again = ecr.describe_images(repositoryName=empty_repo, maxResults=1)
    assert again["imageDetails"] == [] and "nextToken" not in again, (
        f"after the refusal the empty repository's image page was {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
