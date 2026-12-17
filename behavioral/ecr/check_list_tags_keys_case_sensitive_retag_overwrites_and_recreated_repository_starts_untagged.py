"""list-tags-keys-case-sensitive-retag-overwrites-and-recreated-repository-starts-untagged."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-keys-case-sensitive-retag-overwrites-and-recreated-repository-starts-untagged"
GROUP = "tagging"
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


def _listed(ecr, arn: str) -> list[tuple[str, str]]:
    return sorted((t["Key"], t["Value"]) for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"])


def _settle(ecr, arn: str, want: list[tuple[str, str]], budget_s: float = 30.0) -> list:
    """Poll ListTagsForResource until it lists ``want``; raise with the last listing if not."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _listed(ecr, arn)
        if got == want:
            return got
        assert time.monotonic() < deadline, f"tags listed {got!r}, expected {want!r}"
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repository tag keys are case-sensitive and TagResource on an existing key replaces its
    value; tags belong to the repository, so one recreated under the same name lists none.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/ecr-using-tags.html
    """
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-tagcase-")
    first = ecr.create_repository(
        repositoryName=name,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": "blue"}],
    )["repository"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=name, force=True),
                             "RepositoryNotFoundException"))
    arn = first["repositoryArn"]
    _settle(ecr, arn, [("sim2real", CHECK), ("stage", "blue")])

    ecr.tag_resource(resourceArn=arn, tags=[{"Key": "stage", "Value": "green"},
                                            {"Key": "Stage", "Value": "upper"}])
    _settle(ecr, arn, [("Stage", "upper"), ("sim2real", CHECK), ("stage", "green")])

    ecr.untag_resource(resourceArn=arn, tagKeys=["Stage"])
    _settle(ecr, arn, [("sim2real", CHECK), ("stage", "green")])

    ecr.delete_repository(repositoryName=name, force=True)
    second = ecr.create_repository(repositoryName=name)["repository"]
    assert second["repositoryArn"] == arn, (
        "the repository recreated under the same name answered a different ARN than the first"
    )
    _settle(ecr, arn, [])

    ecr.tag_resource(resourceArn=arn, tags=[{"Key": "sim2real", "Value": CHECK}])
    _settle(ecr, arn, [("sim2real", CHECK)])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
