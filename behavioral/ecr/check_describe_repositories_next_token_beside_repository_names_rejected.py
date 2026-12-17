"""describe-repositories-next-token-beside-repository-names-rejected."""
from __future__ import annotations

import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-repositories-next-token-beside-repository-names-rejected"
GROUP = "pagination"
SERVICES = ["ecr"]

_WIDE = 1000
_PAGES_PER_WALK = 40


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _walk(ecr, size: int, max_pages: int) -> tuple[list, str | None, int]:
    """Repository names over ``size``-item pages followed to the last one, the first token issued
    and the number of pages read; a walk longer than ``max_pages`` fails."""
    names, token, first_token = [], None, None
    for pages in range(1, max_pages + 1):
        kwargs = {"maxResults": size}
        if token:
            kwargs["nextToken"] = token
        page = ecr.describe_repositories(**kwargs)
        assert len(page["repositories"]) <= size, (
            f"a page held {len(page['repositories'])} repositories, above maxResults={size}"
        )
        names.extend(r["repositoryName"] for r in page["repositories"])
        token = page.get("nextToken")
        first_token = first_token or token
        if not token:
            return names, first_token, pages
    raise AssertionError(f"DescribeRepositories at maxResults={size} was still paging after {max_pages} pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeRepositories pages followed to the end list the check's repositories once each, as the
    widest page size does, and an issued token is refused beside repositoryNames, which alone succeeds.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeRepositories.html
    """
    ecr = ctx.client("ecr")
    stem = ctx.unique_name("sim2real-drpage-").lower()
    own = [f"{stem}/r{i}" for i in range(3)]
    for name in own:
        ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(lambda n=name: ecr.delete_repository(repositoryName=n, force=True))

    # The list has no name filter, so the page size scales with the registry: every walk ends
    # within a bounded number of calls, and the check's own repositories are compared alone.
    deadline = time.monotonic() + 60
    while True:
        wide, _, _ = _walk(ecr, _WIDE, 1 + 2 * _PAGES_PER_WALK)
        if set(own) <= set(wide) or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert set(own) <= set(wide), f"the maxResults={_WIDE} list missed own repositories: {sorted(set(own) - set(wide))!r}"
    size = math.ceil(len(wide) / _PAGES_PER_WALK)
    walked, token, pages = _walk(ecr, size, math.ceil(len(wide) / size) + 2)
    assert len(walked) == len(set(walked)), "the paged walk listed a repository twice"
    assert pages >= 2 and isinstance(token, str) and token, (
        f"{len(wide)} repositories at {size} per page took {pages} pages and issued token {type(token).__name__}"
    )

    mine_paged = sorted(n for n in walked if n.startswith(stem + "/"))
    mine_wide = sorted(n for n in wide if n.startswith(stem + "/"))
    assert mine_paged == mine_wide == sorted(own), (
        f"own repositories: paged {mine_paged!r}, maxResults={_WIDE} {mine_wide!r}, created {sorted(own)!r}"
    )

    code, message = _refusal(lambda: ecr.describe_repositories(repositoryNames=[own[0]], nextToken=token))
    assert (code, message) == (
        "InvalidParameterException",
        "Invalid parameter at 'NextToken' failed to satisfy constraint: "
        "'Cannot provide NextToken if providing RepositoryNames'",
    ), f"nextToken beside repositoryNames answered {code!r}: {message!r}"

    named = ecr.describe_repositories(repositoryNames=[own[0]])["repositories"]
    assert [r["repositoryName"] for r in named] == [own[0]], (
        f"repositoryNames alone returned {[r['repositoryName'] for r in named]!r}, expected [{own[0]!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
