"""describe-repositories-name-list-with-one-missing-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-repositories-name-list-with-one-missing-name-rejected"
GROUP = "repository-lookup"
SERVICES = ["ecr"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _gone_message(name: str, account: str) -> str:
    return f"The repository with name '{name}' does not exist in the registry with id '{account}'"


def _drop_repo(ecr, name: str) -> None:
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DescribeRepositories with a repositoryNames list answers exactly the named repositories, and
    one unknown name in the list refuses the whole call RepositoryNotFoundException naming it."""
    ecr = ctx.client("ecr")
    first = ctx.unique_name("sim2real-ecr-list-a-").lower()
    second = ctx.unique_name("sim2real-ecr-list-b-").lower()
    unknown = ctx.unique_name("sim2real-ecr-list-none-").lower()

    arns = {}
    for name in (first, second):
        made = ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(lambda n=name: _drop_repo(ecr, n))
        arn = made["repository"]["repositoryArn"]
        assert re.fullmatch(
            rf"arn:[^:]+:ecr:{re.escape(ctx.region)}:{ctx.account}:repository/{re.escape(name)}", arn
        ), (
            f"CreateRepository answered a repositoryArn of length {len(arn)} that does not name "
            f"{name!r} in this account and Region"
        )
        arns[name] = arn

    both = ecr.describe_repositories(repositoryNames=[first, second])["repositories"]
    got = {r["repositoryName"]: r["repositoryArn"] for r in both}
    assert got == arns, f"naming two repositories described {got!r}, expected {arns!r}"
    assert len(both) == 2, f"two names described {len(both)} entries"

    code, message = _refusal(
        lambda: ecr.describe_repositories(repositoryNames=[first, unknown, second])
    )
    assert (code, message) == ("RepositoryNotFoundException", _gone_message(unknown, ctx.account)), (
        f"a list holding one unknown name answered {(code, message)!r}"
    )

    ecr.delete_repository(repositoryName=second, force=True)
    deadline = time.monotonic() + 60
    while True:
        try:
            ecr.describe_repositories(repositoryNames=[first, second])
        except ClientError as exc:
            refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{second!r} was still described 60 s after its delete")
        time.sleep(1)
    assert refused == ("RepositoryNotFoundException", _gone_message(second, ctx.account)), (
        f"a list holding a deleted repository answered {refused!r}"
    )

    left = ecr.describe_repositories(repositoryNames=[first])["repositories"]
    assert [r["repositoryArn"] for r in left] == [arns[first]], (
        f"the surviving repository alone described {left!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
