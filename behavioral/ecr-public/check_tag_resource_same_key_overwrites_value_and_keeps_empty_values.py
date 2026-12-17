"""tag-resource-same-key-overwrites-value-and-keeps-empty-values."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-same-key-overwrites-value-and-keeps-empty-values"
GROUP = "repository-tagging"
SERVICES = ["ecr-public"]


def _public_client(ctx):
    """ECR Public serves its API from us-east-1 only."""
    return ctx.client("ecr-public", region="us-east-1")


def _remove(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _pairs(ecr, arn):
    return sorted((t["Key"], t["Value"]) for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource with a key the repository already has replaces its value rather than adding a
    second entry, keeps untouched keys, and stores an empty-string value as an empty string.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/public/ecr-public-using-tags.html
    """
    ecr = _public_client(ctx)
    name = ctx.unique_name("sim2real-tagoverwrite-").lower()
    repo = ecr.create_repository(
        repositoryName=name,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": "bronze"},
              {"Key": "keep", "Value": "as-is"}],
    )["repository"]
    ctx.on_cleanup(lambda: _remove(ecr, name))
    arn = repo["repositoryArn"]
    assert arn == f"arn:aws:ecr-public::{ctx.account}:repository/{name}", (
        f"CreateRepository returned an ARN of shape {arn.split(':')[:3]!r}, "
        "not arn:aws:ecr-public::<account>:repository/<name>"
    )

    ecr.tag_resource(resourceArn=arn, tags=[{"Key": "tier", "Value": "gold"},
                                            {"Key": "note", "Value": ""}])
    merged = _pairs(ecr, arn)
    assert merged == [("keep", "as-is"), ("note", ""), ("sim2real", CHECK), ("tier", "gold")], (
        f"tags after overwriting one key and adding an empty value: {merged!r}"
    )

    # Overwriting the empty value with text, and the text back with empty, round-trips both ways.
    ecr.tag_resource(resourceArn=arn, tags=[{"Key": "note", "Value": "set"},
                                            {"Key": "tier", "Value": ""}])
    swapped = _pairs(ecr, arn)
    assert swapped == [("keep", "as-is"), ("note", "set"), ("sim2real", CHECK), ("tier", "")], (
        f"tags after the second overwrite: {swapped!r}"
    )

    described = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryArn"] for r in described] == [arn], (
        f"DescribeRepositories found {len(described)} record(s) for the tagged repository"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
