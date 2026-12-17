"""set-image-status-rejects-the-free-repository-type."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-image-status-rejects-the-free-repository-type"
GROUP = "repository-types"
SERVICES = ["ecr-public"]


def _refusal(call):
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_free(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Image deprecation exists only for premium repositories: SetImageStatus with type FREE is an
    invalid parameter on an existing free repository, and DEPRECATED needs a deprecation period.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-ecrpub-imgstat-")
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _drop_free(ecr, n))
    listed = ecr.describe_images(repositoryName=name, repositoryType="FREE")["imageDetails"]
    assert listed == [], f"a new free repository should hold no images, got {listed!r}"

    free = _refusal(
        lambda: ecr.set_image_status(
            repositoryName=name, repositoryType="FREE", imageId={"imageTag": "release"},
            status="DEPRECATED", deprecationPeriodDays=90,
        )
    )
    assert free == (
        "InvalidParameterException",
        "Invalid parameter at 'repositoryType' failed to satisfy constraint: "
        "'repositoryType 'FREE' does not support setting image status; only 'PREMIUM' does'",
    ), f"SetImageStatus with type FREE: {free!r}"

    no_period = _refusal(
        lambda: ecr.set_image_status(
            repositoryName=name, repositoryType="PREMIUM", imageId={"imageTag": "release"},
            status="DEPRECATED",
        )
    )
    assert no_period == (
        "InvalidParameterException",
        "Invalid parameter at 'deprecationPeriodDays' failed to satisfy constraint: "
        "'deprecationPeriodDays is required when status is 'DEPRECATED'. Add deprecationPeriodDays and retry.'",
    ), f"SetImageStatus DEPRECATED without a period: {no_period!r}"

    # With the legal type and a period inside 90..365 the request is well formed and is refused
    # only because no premium repository of this name exists.
    premium = _refusal(
        lambda: ecr.set_image_status(
            repositoryName=name, repositoryType="PREMIUM", imageId={"imageTag": "release"},
            status="DEPRECATED", deprecationPeriodDays=90,
        )
    )
    assert premium == (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    ), f"SetImageStatus with type PREMIUM and a period: {premium!r}"

    after = ecr.describe_images(repositoryName=name, repositoryType="FREE")["imageDetails"]
    assert after == [], f"the free repository should still hold no images, got {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
