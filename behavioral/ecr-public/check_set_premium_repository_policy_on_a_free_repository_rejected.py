"""set-premium-repository-policy-on-a-free-repository-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-premium-repository-policy-on-a-free-repository-rejected"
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
    """SetPremiumRepositoryPolicy never writes a free repository's policy: it is refused as
    not-found, the free repository stays policy-less, and SetRepositoryPolicy then attaches it.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-ecrpub-prempol-")
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _drop_free(ecr, n))
    document = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountReadsImages",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "ecr-public:DescribeImages",
        }],
    }
    absent = f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'"
    no_policy = (
        "RepositoryPolicyNotFoundException",
        f"Repository policy does not exist for the repository with name '{name}' "
        f"in the registry with id '{ctx.account}'",
    )

    got = _refusal(
        lambda: ecr.set_premium_repository_policy(repositoryName=name, policyText=json.dumps(document))
    )
    assert got == ("RepositoryNotFoundException", absent), f"SetPremiumRepositoryPolicy: {got!r}"

    unset = _refusal(lambda: ecr.get_repository_policy(repositoryName=name))
    assert unset == no_policy, f"the free repository's policy after the premium write: {unset!r}"

    ecr.set_repository_policy(repositoryName=name, policyText=json.dumps(document))
    read = ecr.get_repository_policy(repositoryName=name)
    stored = json.loads(read["policyText"])
    assert stored == document, (
        f"GetRepositoryPolicy returned statements {[st.get('Sid') for st in stored.get('Statement', [])]!r} "
        f"with actions {[st.get('Action') for st in stored.get('Statement', [])]!r}, "
        "expected the one statement just set"
    )
    premium = _refusal(lambda: ecr.get_premium_repository_policy(repositoryName=name))
    assert premium == ("RepositoryNotFoundException", absent), (
        f"the free policy must not surface as a premium one: {premium!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
