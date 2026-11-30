"""ecsdeploy-duplicate-repository-name-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-duplicate-repository-name-rejected"
GROUP = "negative-boundary"
SERVICES = ["ecr"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRepository on an existing name is refused, with the exact message AWS returns, and a
    retry that asks for a different scan and mutability setting still leaves the original
    repository's configuration and arn untouched: ECR does not merge or replace on conflict.
    """
    ecr = ctx.client("ecr")
    made = _repo(ctx, ecr)
    name = made["repositoryName"]
    code, message = _error(lambda: ecr.create_repository(
        repositoryName=name, imageScanningConfiguration={"scanOnPush": True},
        imageTagMutability="IMMUTABLE"))
    assert code == "RepositoryAlreadyExistsException", (
        f"re-creating repository {name!r} must be refused; got {code!r}")
    expected_message = (
        f"The repository with name '{name}' already exists in the registry with id '{ctx.account}'")
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"
    repo = ecr.describe_repositories(repositoryNames=[name])["repositories"][0]
    assert (repo["repositoryArn"], repo["imageScanningConfiguration"], repo["imageTagMutability"]) == (
        made["repositoryArn"], {"scanOnPush": False}, "MUTABLE"), (
        f"the refused call must not change the repository; got {repo!r}")


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _teardown(fn, *, timeout_s: float = 600.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining.

    A NotFound counts as done. Anything else, once the deadline passes, raises.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ClusterContainsServicesException",
                                 "ClusterContainsTasksException", "UpdateInProgressException")
            if not retryable or time.monotonic() > deadline:
                raise
        time.sleep(10.0)


def _repo(ctx, ecr) -> dict:
    """An ECR repository configured with no scan on push and AES256 encryption."""
    name = ctx.unique_name("sim2real-ecsdeploy-repo-")
    repo = ecr.create_repository(
        repositoryName=name, imageScanningConfiguration={"scanOnPush": False},
        encryptionConfiguration={"encryptionType": "AES256"},
        tags=[{"Key": "sim2real", "Value": "ecsdeploy"}])["repository"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ecr.delete_repository(repositoryName=name, force=True)))
    return repo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
