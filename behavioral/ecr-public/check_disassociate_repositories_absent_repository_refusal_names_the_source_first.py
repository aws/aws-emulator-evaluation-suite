"""disassociate-repositories-absent-repository-refusal-names-the-source-first."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-repositories-absent-repository-refusal-names-the-source-first"
GROUP = "repository-association"
SERVICES = ["ecr-public"]


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _remove_repository(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DisassociateRepositories looks up the source repository, as the type it is sent as, before
    the associated one, and its refusal names the first that is missing.
    """
    ecr = ctx.client("ecr-public")
    free = ctx.unique_name("sim2real-unpair-free-")
    premium = ctx.unique_name("sim2real-unpair-prem-")
    never = ctx.unique_name("sim2real-unpair-none-")
    ecr.create_repository(repositoryName=free, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=free: _remove_repository(ecr, n))

    def missing(name):
        return (
            "RepositoryNotFoundException",
            f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
        )

    def unpair(source, source_type, target, target_type):
        return _refused(lambda: ecr.disassociate_repositories(
            repositoryName=source, repositoryType=source_type,
            associatedRepositoryName=target, associatedRepositoryType=target_type))

    forward = unpair(free, "FREE", premium, "PREMIUM")
    assert forward == missing(premium), (
        f"an existing FREE source and an absent PREMIUM target answered {forward!r}"
    )
    both_absent = unpair(never, "FREE", premium, "PREMIUM")
    assert both_absent == missing(never), (
        f"an absent FREE source and an absent PREMIUM target answered {both_absent!r}"
    )
    reverse = unpair(premium, "PREMIUM", free, "FREE")
    assert reverse == missing(premium), (
        f"an absent PREMIUM source and an existing FREE target answered {reverse!r}"
    )
    # The free repository's own name, sent as PREMIUM, is not found: lookup follows the type.
    as_premium = unpair(free, "PREMIUM", premium, "FREE")
    assert as_premium == missing(free), (
        f"the free repository's name sent as the PREMIUM source answered {as_premium!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
