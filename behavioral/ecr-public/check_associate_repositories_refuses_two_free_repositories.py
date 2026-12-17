"""associate-repositories-refuses-two-free-repositories."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-repositories-refuses-two-free-repositories"
GROUP = "error-semantics"
SERVICES = ["ecr-public"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo`` and raises on anything but the named not-found codes."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _associations(ecr, names):
    """repositoryName -> its associatedRepositories list, read through DescribeRepositories."""
    found = ecr.describe_repositories(repositoryNames=names)["repositories"]
    assert sorted(r["repositoryName"] for r in found) == sorted(names), (
        f"DescribeRepositories for {sorted(names)!r} returned {found!r}"
    )
    return {r["repositoryName"]: r.get("associatedRepositories", []) for r in found}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateRepositories refuses a pairing of two FREE repositories before it looks either up,
    and neither repository gains an association.

    Reference: https://docs.aws.amazon.com/AmazonECRPublic/latest/APIReference/API_AssociateRepositories.html
    """
    ecr = ctx.client("ecr-public")
    first = ctx.unique_name("sim2real-behav-ecrpub-assoc-")
    second = ctx.unique_name("sim2real-behav-ecrpub-assoc-peer-")
    for name in (first, second):
        ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(
            _teardown(lambda n=name: ecr.delete_repository(repositoryName=n),
                      "RepositoryNotFoundException")
        )

    before = _associations(ecr, [first, second])
    assert before == {first: [], second: []}, f"new repositories carried associations: {before!r}"

    code, message = _refusal(
        lambda: ecr.associate_repositories(
            repositoryName=first, repositoryType="FREE",
            associatedRepositoryName=second, associatedRepositoryType="FREE",
        )
    )
    expected = (
        "InvalidParameterException",
        "Invalid parameter at 'repositoryType' failed to satisfy constraint: 'one repository "
        "must be FREE and the other PREMIUM. Choose one FREE repository and one PREMIUM "
        "repository, then retry.'",
    )
    assert (code, message) == expected, f"pairing two FREE repositories answered {(code, message)!r}"

    # The type pairing is judged before any lookup: naming a repository that was never created
    # still answers the pairing refusal, not a not-found.
    never_created = ctx.unique_name("sim2real-behav-ecrpub-assoc-absent-")
    code, message = _refusal(
        lambda: ecr.associate_repositories(
            repositoryName=first, repositoryType="FREE",
            associatedRepositoryName=never_created, associatedRepositoryType="FREE",
        )
    )
    assert (code, message) == expected, (
        f"pairing two FREE repositories, one never created, answered {(code, message)!r}"
    )

    # A legal type pairing passes that validation and reaches the lookup: the second name is
    # a free repository, so no premium repository of that name exists.
    code, message = _refusal(
        lambda: ecr.associate_repositories(
            repositoryName=first, repositoryType="FREE",
            associatedRepositoryName=second, associatedRepositoryType="PREMIUM",
        )
    )
    expected = (
        "RepositoryNotFoundException",
        f"The repository with name '{second}' does not exist in the registry with id "
        f"'{ctx.account}'",
    )
    assert (code, message) == expected, (
        f"a FREE-to-PREMIUM pairing naming a free repository answered {(code, message)!r}"
    )

    after = _associations(ecr, [first, second])
    assert after == {first: [], second: []}, f"refused pairings left associations: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
