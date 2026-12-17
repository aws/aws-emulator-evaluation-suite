"""premium-operations-on-a-free-repository-name-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "premium-operations-on-a-free-repository-name-rejected"
GROUP = "premium-namespace"
SERVICES = ["ecr-public"]

_NAME_PATTERN = (
    "Invalid parameter at 'repositoryName' failed to satisfy constraint: 'must satisfy regular "
    r"expression '[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*''"
)
_BAD_POLICY = (
    "Invalid parameter at 'PolicyText' failed to satisfy constraint: 'Invalid repository policy "
    "provided'"
)
_LONG_DESCRIPTION = (
    "Invalid parameter at 'catalogData.description' failed to satisfy constraint: 'Member must "
    "have length less than or equal to 1024'"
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
    """Premium delete, policy and catalog calls on a free repository's name find no repository, yet
    refuse an off-pattern name, unparsable policy or over-long description on those rules first;
    the free repository keeps existing with no policy and no catalog data.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-premns-")
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_repository(ecr, name))
    not_found = (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    )
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountLayerCheck",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": ["ecr-public:BatchCheckLayerAvailability"],
        }],
    })

    def calls(target):
        return {
            "DeletePremiumRepository": lambda: ecr.delete_premium_repository(repositoryName=target),
            "SetPremiumRepositoryPolicy": lambda: ecr.set_premium_repository_policy(
                repositoryName=target, policyText=policy),
            "PutPremiumRepositoryCatalogData": lambda: ecr.put_premium_repository_catalog_data(
                repositoryName=target, catalogData={"description": "premium text"}),
            "GetPremiumRepositoryCatalogData": lambda: ecr.get_premium_repository_catalog_data(
                repositoryName=target),
        }

    # Uppercase breaks the repository name pattern, which each operation checks before any lookup.
    for op, call in calls(name.upper()).items():
        got = _refusal(call)
        assert got == ("InvalidParameterException", _NAME_PATTERN), (
            f"{op} on a name with uppercase letters answered {got!r}"
        )
    for op, call in calls(name).items():
        got = _refusal(call)
        assert got == not_found, f"{op} on a free repository's name answered {got!r}"

    unparsed = _refusal(lambda: ecr.set_premium_repository_policy(
        repositoryName=name, policyText="not-json"))
    assert unparsed == ("InvalidParameterException", _BAD_POLICY), (
        f"SetPremiumRepositoryPolicy with text that is not JSON answered {unparsed!r}"
    )
    too_long = _refusal(lambda: ecr.put_premium_repository_catalog_data(
        repositoryName=name, catalogData={"description": "d" * 1025}))
    assert too_long == ("InvalidParameterException", _LONG_DESCRIPTION), (
        f"PutPremiumRepositoryCatalogData with a 1025-character description answered {too_long!r}"
    )

    listed = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryName"] for r in listed] == [name], (
        f"DeletePremiumRepository left {len(listed)} free repository record(s), expected 1"
    )
    no_policy = _refusal(lambda: ecr.get_repository_policy(repositoryName=name))
    assert no_policy == (
        "RepositoryPolicyNotFoundException",
        f"Repository policy does not exist for the repository with name '{name}' in the "
        f"registry with id '{ctx.account}'",
    ), f"GetRepositoryPolicy on the free repository answered {no_policy!r}"
    catalog = ecr.get_repository_catalog_data(repositoryName=name)["catalogData"]
    assert catalog == {}, f"the free repository's catalog data became {catalog!r}"

    ecr.delete_repository(repositoryName=name)
    gone = _refusal(lambda: ecr.describe_repositories(repositoryNames=[name]))
    assert gone == not_found, f"after DeleteRepository the free repository read as {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
