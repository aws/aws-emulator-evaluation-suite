"""set-repository-policy-on-deleted-repository-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-repository-policy-on-deleted-repository-rejected"
GROUP = "repository-policy"
SERVICES = ["ecr"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _drop_repo(ecr, name: str) -> None:
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetRepositoryPolicy on a repository that was deleted is refused RepositoryNotFoundException,
    not RepositoryPolicyNotFoundException, although the same policy set while it existed."""
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecr-gonepol-").lower()
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_repo(ecr, name))

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountReads",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": ["ecr:DescribeImages", "ecr:ListImages"],
        }],
    }
    text = json.dumps(policy)
    ecr.set_repository_policy(repositoryName=name, policyText=text)
    held = json.loads(ecr.get_repository_policy(repositoryName=name)["policyText"])
    assert held == policy, f"the live repository holds policy {held!r}, expected {policy!r}"

    ecr.delete_repository(repositoryName=name, force=True)
    missing = f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'"
    deadline = time.monotonic() + 60
    while True:
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
                raise
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{name!r} was still described 60 s after its delete")
        time.sleep(1)

    got = _refusal(lambda: ecr.set_repository_policy(repositoryName=name, policyText=text))
    assert got == ("RepositoryNotFoundException", missing), (
        f"setting a policy on the deleted repository answered {got!r}"
    )
    read = _refusal(lambda: ecr.get_repository_policy(repositoryName=name))
    assert read == ("RepositoryNotFoundException", missing), (
        f"after the refused set, reading the policy answered {read!r}"
    )
    described = _refusal(lambda: ecr.describe_repositories(repositoryNames=[name]))
    assert described == ("RepositoryNotFoundException", missing), (
        f"the refused set left the repository describable: {described!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
