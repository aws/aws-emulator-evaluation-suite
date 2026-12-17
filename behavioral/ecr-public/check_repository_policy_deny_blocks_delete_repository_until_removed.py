"""repository-policy-deny-blocks-delete-repository-until-removed."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repository-policy-deny-blocks-delete-repository-until-removed"
GROUP = "repository-policy"
SERVICES = ["ecr-public"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an answer instead raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, it answered {answer!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deny_delete(account):
    """Deny only DeleteRepository to every principal of this account."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "KeepRepository",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": ["ecr-public:DeleteRepository"],
        }],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A repository policy that denies DeleteRepository to the account refuses the delete, forced
    or not, as an explicit resource-policy deny and the repository stays; with the policy
    removed the identical delete succeeds."""
    ecr = ctx.client("ecr-public")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    name = ctx.unique_name("sim2real-keeprepo-")
    arn = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]["repositoryArn"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=name, force=True),
                             "RepositoryNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws:ecr-public::{ctx.account}:repository/{re.escape(name)}", arn), (
        f"the created repository's ARN {arn!r} is not the registry-wide repository ARN form"
    )

    ecr.set_repository_policy(repositoryName=name, policyText=_deny_delete(ctx.account))
    # Runs before the repository's delete: the Deny would refuse it otherwise.
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository_policy(repositoryName=name),
                             "RepositoryPolicyNotFoundException", "RepositoryNotFoundException"))
    stored = json.loads(ecr.get_repository_policy(repositoryName=name)["policyText"])
    assert [s["Effect"] for s in stored["Statement"]] == ["Deny"], (
        f"the stored policy reads back as {stored!r}"
    )

    denied = (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: ecr-public:DeleteRepository on resource: "
        f"{arn} with an explicit deny in a resource-based policy",
    )
    plain = _refusal(lambda: ecr.delete_repository(repositoryName=name))
    assert plain == denied, f"DeleteRepository under the Deny answered {plain!r}"
    forced = _refusal(lambda: ecr.delete_repository(repositoryName=name, force=True))
    assert forced == denied, f"a forced DeleteRepository under the Deny answered {forced!r}"

    still = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryArn"] for r in still] == [arn], (
        f"after the refused deletes the repository reads back as {len(still)} record(s)"
    )

    ecr.delete_repository_policy(repositoryName=name)
    gone_policy = _refusal(lambda: ecr.get_repository_policy(repositoryName=name))
    assert gone_policy == (
        "RepositoryPolicyNotFoundException",
        f"Repository policy does not exist for the repository with name '{name}' in the registry "
        f"with id '{ctx.account}'",
    ), f"GetRepositoryPolicy after removing the policy answered {gone_policy!r}"

    removed = ecr.delete_repository(repositoryName=name)["repository"]
    assert removed["repositoryArn"] == arn, (
        f"the delete without the policy answered a repository record {removed!r}"
    )
    absent = _refusal(lambda: ecr.describe_repositories(repositoryNames=[name]))
    assert absent == (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    ), f"DescribeRepositories after the delete answered {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
