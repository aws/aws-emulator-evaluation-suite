"""create-repository-tag-key-over-128-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-tag-key-over-128-characters-rejected"
GROUP = "tag-limits"
SERVICES = ["ecr-public"]

KEY_LIMIT = 128


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"the request was accepted, answer: {answer!r}")


def _drop_repository(ecr, name):
    """Force-delete one repository; only its not-found code counts as already gone."""

    def undo():
        try:
            ecr.delete_repository(repositoryName=name, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
                raise

    return undo


def _tag_map_until(ecr, arn, wanted, budget_s=60.0):
    """Poll ListTagsForResource until the tag map equals ``wanted``; raise with the last map."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}
        if seen == wanted:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"tags on the repository never became {wanted!r}; last read {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateRepository refuses a tag key one character past 128 with InvalidParameterException
    and creates no repository; the same name with a 128-character key is created carrying that tag.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-ecrpub-tagkey-").lower()
    marker = {"Key": "sim2real", "Value": CHECK}
    ctx.on_cleanup(_drop_repository(ecr, name))

    too_long = "k" * (KEY_LIMIT + 1)
    got = _refusal(
        lambda: ecr.create_repository(
            repositoryName=name, tags=[marker, {"Key": too_long, "Value": "over"}]
        )
    )
    expected = (
        "InvalidParameterException",
        "Invalid parameter at 'tags.2.member.key' failed to satisfy constraint: "
        f"'Member must have length less than or equal to {KEY_LIMIT}'",
    )
    assert got == expected, f"a {KEY_LIMIT + 1}-character tag key was answered {got!r}, expected {expected!r}"

    missing = _refusal(lambda: ecr.describe_repositories(repositoryNames=[name]))
    absent = (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    )
    assert missing == absent, f"after the refused create the repository read gave {missing!r}, expected {absent!r}"

    at_limit = "k" * KEY_LIMIT
    created = ecr.create_repository(
        repositoryName=name, tags=[marker, {"Key": at_limit, "Value": "at"}]
    )["repository"]
    assert created["repositoryName"] == name, f"created repository is named {created['repositoryName']!r}"
    arn = created["repositoryArn"]
    assert re.fullmatch(rf"arn:[^:]+:ecr-public::{ctx.account}:repository/{re.escape(name)}", arn), (
        f"repositoryArn is not the account's repository ARN for the name; {len(arn.split(':'))} fields"
    )

    listed = [
        r["repositoryName"] for r in ecr.describe_repositories(repositoryNames=[name])["repositories"]
    ]
    assert listed == [name], f"DescribeRepositories by name returned {listed!r}"

    _tag_map_until(ecr, arn, {"sim2real": CHECK, at_limit: "at"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
