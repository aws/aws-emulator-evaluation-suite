"""create-repository-without-registry-id-lands-in-the-callers-registry."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-without-registry-id-lands-in-the-callers-registry"
GROUP = "default-registry"
SERVICES = ["ecr"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_repository(ecr, name: str) -> None:
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A repository created with no registryId belongs to the caller's own registry: an explicit
    registryId of the caller's account reads it back and refuses a second create of that name.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_CreateRepository.html
    """
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-defreg-").lower()

    made = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(lambda n=name: _drop_repository(ecr, n))

    assert made["registryId"] == ctx.account, (
        f"create without registryId answered registryId of length {len(made['registryId'])}, "
        "not the caller's account"
    )
    arn = made["repositoryArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:ecr:{re.escape(ctx.region)}:{ctx.account}:repository/{re.escape(name)}",
        arn,
    ), f"repositoryArn does not name the caller's account, region and repository: shape {len(arn)} chars"

    explicit = ecr.describe_repositories(registryId=ctx.account, repositoryNames=[name])
    rows = explicit["repositories"]
    assert [r["repositoryName"] for r in rows] == [name], (
        f"describe with an explicit registryId returned {[r['repositoryName'] for r in rows]!r}"
    )
    assert rows[0]["repositoryArn"] == arn and rows[0]["registryId"] == ctx.account, (
        "the explicitly addressed registry holds a repository with a different ARN or registryId"
    )

    implicit = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryArn"] for r in implicit] == [arn], (
        f"describe without registryId returned {len(implicit)} row(s) that differ from the created one"
    )

    got = _refusal(lambda: ecr.create_repository(registryId=ctx.account, repositoryName=name))
    assert got == (
        "RepositoryAlreadyExistsException",
        f"The repository with name '{name}' already exists in the registry with id '{ctx.account}'",
    ), f"a second create naming the caller's registry explicitly answered code {got[0]!r}, message {got[1]!r}"

    after = ecr.describe_repositories(registryId=ctx.account, repositoryNames=[name])["repositories"]
    assert [(r["repositoryArn"], r["createdAt"]) for r in after] == [(arn, made["createdAt"])], (
        "the refused create replaced or duplicated the repository"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
