"""describe-premium-repositories-quotes-a-foreign-page-token-as-invalid."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-premium-repositories-quotes-a-foreign-page-token-as-invalid"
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
    """DescribePremiumRepositories refuses a live nextToken that DescribeRepositories issued, with
    a message quoting that token, while the token still continues the listing that issued it.
    """
    ecr = ctx.client("ecr-public")
    free_repo = ctx.unique_name("sim2real-behav-ecrpub-premtok-")
    peer_repo = ctx.unique_name("sim2real-behav-ecrpub-premtok-peer-")
    for name in (free_repo, peer_repo):
        ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(
            _teardown(lambda n=name: ecr.delete_repository(repositoryName=n),
                      "RepositoryNotFoundException")
        )

    listed = ecr.describe_repositories(repositoryNames=[free_repo])["repositories"]
    assert [r["repositoryName"] for r in listed] == [free_repo], (
        f"DescribeRepositories naming the new repository returned {listed!r}"
    )

    token = ecr.describe_repositories(maxResults=1).get("nextToken")
    assert isinstance(token, str) and token, (
        f"a one-item repository page with at least two repositories carried nextToken {token!r}"
    )

    code, message = _refusal(
        lambda: ecr.describe_premium_repositories(maxResults=1, nextToken=token)
    )
    expected = ("InvalidParameterException", f"The next token {token} is invalid")
    assert (code, message) == expected, (
        f"DescribePremiumRepositories with a repository-listing token answered "
        f"{(code, message)!r}"
    )

    # The same token still continues the listing that issued it.
    following = ecr.describe_repositories(maxResults=1, nextToken=token)
    assert len(following["repositories"]) == 1, (
        f"the repository listing continued with {len(following['repositories'])} repositories"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
