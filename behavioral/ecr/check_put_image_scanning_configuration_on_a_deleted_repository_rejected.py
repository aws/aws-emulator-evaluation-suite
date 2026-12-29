"""put-image-scanning-configuration-on-a-deleted-repository-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-image-scanning-configuration-on-a-deleted-repository-rejected"
GROUP = "image-scanning"
SERVICES = ["ecr"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _gone(ecr, repo: str):
    """The (code, message) DescribeRepositories refuses ``repo`` with, or its listing if it exists."""
    try:
        return ecr.describe_repositories(repositoryNames=[repo])["repositories"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _scan_on_push(ecr, repo: str) -> list:
    repos = ecr.describe_repositories(repositoryNames=[repo])["repositories"]
    return [(r["repositoryName"], r["imageScanningConfiguration"]["scanOnPush"]) for r in repos]


def _settles(read, want, budget_s: float):
    """Poll ``read()`` until it returns ``want``; raise with the last answer on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"read settled on {got!r}, expected {want!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutImageScanningConfiguration on a deleted repository is refused RepositoryNotFoundException;
    a repository recreated under that name starts with scanOnPush off and accepts the same call.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_PutImageScanningConfiguration.html
    """
    ecr = ctx.client("ecr")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    poll_s = max(5.0, min(60.0, left / 5))
    repo = ctx.unique_name("sim2real-scanconf-").lower()
    missing = (
        "RepositoryNotFoundException",
        f"The repository with name '{repo}' does not exist in the registry with id '{ctx.account}'",
    )

    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))
    _settles(lambda: _scan_on_push(ecr, repo), [(repo, False)], poll_s)

    put = ecr.put_image_scanning_configuration(
        repositoryName=repo, imageScanningConfiguration={"scanOnPush": True})
    assert put["imageScanningConfiguration"] == {"scanOnPush": True}, f"the put answered {put!r}"
    _settles(lambda: _scan_on_push(ecr, repo), [(repo, True)], poll_s)

    ecr.delete_repository(repositoryName=repo)
    _settles(lambda: _gone(ecr, repo), missing, poll_s)

    refused = _refusal(lambda: ecr.put_image_scanning_configuration(
        repositoryName=repo, imageScanningConfiguration={"scanOnPush": False}))
    assert refused == missing, f"PutImageScanningConfiguration on the deleted name answered {refused!r}"
    still_gone = _refusal(lambda: ecr.describe_repositories(repositoryNames=[repo]))
    assert still_gone == missing, f"the refused put left the name answering {still_gone!r}"

    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))
    _settles(lambda: _scan_on_push(ecr, repo), [(repo, False)], poll_s)
    again = ecr.put_image_scanning_configuration(
        repositoryName=repo, imageScanningConfiguration={"scanOnPush": True})
    assert again["repositoryName"] == repo and again["registryId"] == ctx.account, (
        f"the put on the recreated repository answered {again!r}"
    )
    _settles(lambda: _scan_on_push(ecr, repo), [(repo, True)], poll_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
