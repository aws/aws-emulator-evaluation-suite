"""ecsdeploy-repository-config-round-trips."""

from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-repository-config-round-trips"
GROUP = "config-round-trip"
SERVICES = ["ecr"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The declared scan setting and the omitted tag-mutability default survive an independent
    DescribeRepositories read, alongside a KMS key never named in the create request: its ARN
    comes only from the service's own resolution of the account's default key.
    """
    ecr = ctx.client("ecr")
    made = _repo(ctx, ecr)
    name = made["repositoryName"]
    got = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert len(got) == 1, f"exactly one repository named {name!r}; got {got!r}"
    repo = got[0]
    for key in ("repositoryArn", "repositoryUri", "registryId"):
        assert repo[key] == made[key], f"{key} differs: describe {repo[key]!r} vs create {made[key]!r}"
    assert repo["imageScanningConfiguration"] == {"scanOnPush": False}, (
        f"scan config {repo['imageScanningConfiguration']!r}")
    assert made["encryptionConfiguration"]["encryptionType"] == "KMS", (
        f"expected encryptionType KMS, got {made['encryptionConfiguration']!r}")
    kms_key_arn = made["encryptionConfiguration"].get("kmsKey")
    assert re.fullmatch(fr"arn:aws:kms:{ctx.region}:{ctx.account}:key/[0-9a-f-]+", kms_key_arn or ""), (
        f"the create request never supplied a kmsKey, so the response must resolve the "
        f"account's default managed key to a real key ARN; got {kms_key_arn!r}")
    assert repo["encryptionConfiguration"] == made["encryptionConfiguration"], (
        f"the resolved key must round-trip through an independent read: describe "
        f"{repo['encryptionConfiguration']!r} vs create {made['encryptionConfiguration']!r}")
    assert repo["imageTagMutability"] == "MUTABLE", (
        f"an omitted tag mutability defaults to MUTABLE; got {repo['imageTagMutability']!r}")
    registry, path = repo["repositoryUri"].split("/", 1)
    assert path == name and registry.split(".", 1)[0] == repo["registryId"] == ctx.account, (
        f"the URI must be <account registry>/<name>; got {repo['repositoryUri']!r}")
    assert repo["repositoryArn"].endswith(f":{ctx.account}:repository/{name}"), (
        f"repository arn {repo['repositoryArn']!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _repo(ctx, ecr) -> dict:
    """An ECR repository with scan-on-push off and KMS encryption left to resolve its own key."""
    name = ctx.unique_name("sim2real-ecsdeploy-repo-")
    repo = ecr.create_repository(
        repositoryName=name, imageScanningConfiguration={"scanOnPush": False},
        encryptionConfiguration={"encryptionType": "KMS"},
        tags=[{"Key": "sim2real", "Value": "ecsdeploy"}])["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=name, force=True),
        "RepositoryNotFoundException"))
    return repo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
