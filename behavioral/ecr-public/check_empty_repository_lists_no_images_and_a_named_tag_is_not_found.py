"""empty-repository-lists-no-images-and-a-named-tag-is-not-found."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "empty-repository-lists-no-images-and-a-named-tag-is-not-found"
GROUP = "image-listing"
SERVICES = ["ecr-public"]


def _public_client(ctx):
    """ECR Public serves its API from us-east-1 only."""
    return ctx.client("ecr-public", region="us-east-1")


def _refused(call):
    """Return (code, message) of the error ``call`` raises; a success is an AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _remove(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A new repository lists no images and no image tags, while naming a tag in DescribeImages is
    refused ImageNotFoundException; the empty repository then deletes without force.
    """
    ecr = _public_client(ctx)
    name = ctx.unique_name("sim2real-emptylist-").lower()
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _remove(ecr, name))

    images = ecr.describe_images(repositoryName=name)
    assert images["imageDetails"] == [], f"a new repository listed images {images['imageDetails']!r}"
    assert "nextToken" not in images, "an empty image listing carried a page token"
    tag_list = ecr.describe_image_tags(repositoryName=name)
    assert tag_list["imageTagDetails"] == [], (
        f"a new repository listed image tags {tag_list['imageTagDetails']!r}"
    )

    tag = "release-1"
    named = _refused(lambda: ecr.describe_images(repositoryName=name, imageIds=[{"imageTag": tag}]))
    assert named == (
        "ImageNotFoundException",
        f"The image with imageId {{imageDigest:'null', imageTag:'{tag}'}} does not exist within "
        f"the repository with name '{name}' in the registry with id '{ctx.account}'",
    ), f"DescribeImages naming tag {tag!r} answered {named!r}"

    # An empty repository needs no force to delete, and afterwards the listing is refused.
    ecr.delete_repository(repositoryName=name)
    after = _refused(lambda: ecr.describe_images(repositoryName=name))
    assert after == (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    ), f"DescribeImages after the delete answered {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
