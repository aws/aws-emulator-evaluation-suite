"""set-image-status-free-type-and-missing-deprecation-period-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-image-status-free-type-and-missing-deprecation-period-rejected"
GROUP = "image-status"
SERVICES = ["ecr-public"]

_FREE_HAS_NO_STATUS = (
    "Invalid parameter at 'repositoryType' failed to satisfy constraint: 'repositoryType 'FREE' "
    "does not support setting image status; only 'PREMIUM' does'"
)
_PERIOD_REQUIRED = (
    "Invalid parameter at 'deprecationPeriodDays' failed to satisfy constraint: "
    "'deprecationPeriodDays is required when status is 'DEPRECATED'. Add deprecationPeriodDays "
    "and retry.'"
)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_repository(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetImageStatus is refused for a FREE repository, and DEPRECATED without deprecationPeriodDays is
    refused before the repository is looked up; with the period the same call reaches the lookup.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-imgstatus-")
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_repository(ecr, name))
    image = {"imageTag": "release"}

    free = _refusal(lambda: ecr.set_image_status(
        repositoryName=name, repositoryType="FREE", imageId=image, status="ACTIVE"))
    assert free == ("InvalidParameterException", _FREE_HAS_NO_STATUS), (
        f"SetImageStatus on a FREE repository answered {free!r}"
    )

    no_period = _refusal(lambda: ecr.set_image_status(
        repositoryName=name, repositoryType="PREMIUM", imageId=image, status="DEPRECATED"))
    assert no_period == ("InvalidParameterException", _PERIOD_REQUIRED), (
        f"DEPRECATED without deprecationPeriodDays answered {no_period!r}"
    )

    not_found = (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    )
    with_period = _refusal(lambda: ecr.set_image_status(
        repositoryName=name, repositoryType="PREMIUM", imageId=image, status="DEPRECATED",
        deprecationPeriodDays=90))
    assert with_period == not_found, (
        f"DEPRECATED with a period on a name no premium repository holds answered {with_period!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
