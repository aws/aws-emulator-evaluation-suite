"""delete-repository-policy-returns-the-removed-policy-text."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-repository-policy-returns-the-removed-policy-text"
GROUP = "repository-policy"
SERVICES = ["ecr-public"]


def _public(ctx):
    # The public registry's control plane answers in us-east-1 only.
    return ctx.client("ecr-public", region="us-east-1")


def _refused(call):
    """(code, message) of a call that must be refused; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _drop(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteRepositoryPolicy answers with the policy it removed, as stored, and the registry and
    repository it removed it from; the repository survives without a policy."""
    ecr = _public(ctx)
    name = ctx.unique_name("sim2real-ecrpub-pold-")
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _drop(ecr, n))

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountDescribe",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "ecr-public:DescribeImages",
        }],
    }
    ecr.set_repository_policy(repositoryName=name, policyText=json.dumps(policy))
    stored = ecr.get_repository_policy(repositoryName=name)["policyText"]
    assert json.loads(stored) == policy, f"GetRepositoryPolicy before the delete: {stored!r}"

    removed = ecr.delete_repository_policy(repositoryName=name)
    assert (removed["registryId"], removed["repositoryName"]) == (ctx.account, name), (
        f"DeleteRepositoryPolicy should name the account's registry and {name!r}: {removed!r}"
    )
    assert removed["policyText"] == stored, (
        f"the removed policyText should equal the stored text {stored!r}: {removed['policyText']!r}"
    )

    no_policy = (
        "RepositoryPolicyNotFoundException",
        f"Repository policy does not exist for the repository with name '{name}' "
        f"in the registry with id '{ctx.account}'",
    )
    got = _refused(lambda: ecr.get_repository_policy(repositoryName=name))
    assert got == no_policy, f"GetRepositoryPolicy after the delete: {got!r}"
    got = _refused(lambda: ecr.delete_repository_policy(repositoryName=name))
    assert got == no_policy, f"a second DeleteRepositoryPolicy: {got!r}"

    still = [r["repositoryName"] for r in ecr.describe_repositories(repositoryNames=[name])["repositories"]]
    assert still == [name], f"the repository should survive the policy delete: {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
