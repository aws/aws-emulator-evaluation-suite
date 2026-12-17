"""set-repository-state-free-repository-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-repository-state-free-repository-type-rejected"
GROUP = "repository-state"
SERVICES = ["ecr-public"]

_FREE_HAS_NO_STATE = (
    "Invalid parameter at 'repositoryType' failed to satisfy constraint: 'repositoryType 'FREE' "
    "does not support setting repository state; only 'PREMIUM' does'"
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
    """SetRepositoryState is refused for repositoryType FREE whatever the state, and a PREMIUM call
    on a free repository's name finds no premium repository; neither call creates one. That same-name
    PREMIUM call is the control tying the FREE refusal to repositoryType rather than to the name.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-state-free-")
    created = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]
    ctx.on_cleanup(lambda: _drop_repository(ecr, name))

    for state in ("AVAILABLE", "HIDDEN"):
        got = _refusal(lambda s=state: ecr.set_repository_state(
            repositoryName=name, repositoryType="FREE", state=s))
        assert got == ("InvalidParameterException", _FREE_HAS_NO_STATE), (
            f"setting state {state} on a FREE repository answered {got!r}"
        )

    not_found = (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    )
    as_premium = _refusal(lambda: ecr.set_repository_state(
        repositoryName=name, repositoryType="PREMIUM", state="AVAILABLE"))
    assert as_premium == not_found, (
        f"SetRepositoryState PREMIUM on a free repository's name answered {as_premium!r}"
    )

    premium_read = _refusal(lambda: ecr.describe_premium_repositories(repositoryNames=[name]))
    assert premium_read == not_found, (
        f"DescribePremiumRepositories of the name answered {premium_read!r} after the refused calls"
    )

    after = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryArn"] for r in after] == [created["repositoryArn"]], (
        f"the free repository read back as {len(after)} record(s) with a changed ARN"
    )
    assert after[0]["createdAt"] == created["createdAt"], (
        f"createdAt moved from {created['createdAt']!r} to {after[0]['createdAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
