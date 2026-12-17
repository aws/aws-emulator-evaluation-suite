"""create-repository-tag-value-over-256-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-tag-value-over-256-characters-rejected"
GROUP = "tag-limits"
SERVICES = ["ecr-public"]

VALUE_LIMIT = 256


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


def _tags_settle_to(ecr, arn, wanted, budget_s=60.0):
    """Read the repository's tags until they equal ``wanted``; raise quoting the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}
        if seen == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"repository tags read {seen!r}, never {wanted!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateRepository refuses a 257-character tag value with InvalidParameterException and
    leaves no repository behind; a 256-character value creates it and reads back byte for byte.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-ecrpub-tagval-").lower()
    marker = {"Key": "sim2real", "Value": CHECK}
    ctx.on_cleanup(_drop_repository(ecr, name))

    # A mixed alphabet so a target that truncates or pads the stored value is caught.
    alphabet = "abcdefghij0123456789"
    full = (alphabet * (VALUE_LIMIT // len(alphabet) + 1))[:VALUE_LIMIT]
    over = full + "z"

    got = _refusal(
        lambda: ecr.create_repository(repositoryName=name, tags=[marker, {"Key": "note", "Value": over}])
    )
    expected = (
        "InvalidParameterException",
        "Invalid parameter at 'tags.2.member.value' failed to satisfy constraint: "
        f"'Member must have length less than or equal to {VALUE_LIMIT}'",
    )
    assert got == expected, f"a {len(over)}-character tag value was answered {got!r}, expected {expected!r}"

    read = _refusal(lambda: ecr.describe_repositories(repositoryNames=[name]))
    gone = (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    )
    assert read == gone, f"the refused create left a repository read of {read!r}, expected {gone!r}"

    repo = ecr.create_repository(repositoryName=name, tags=[marker, {"Key": "note", "Value": full}])[
        "repository"
    ]
    assert repo["repositoryName"] == name, f"the repository was created as {repo['repositoryName']!r}"
    arn = repo["repositoryArn"]
    assert re.fullmatch(rf"arn:[^:]+:ecr-public::{ctx.account}:repository/{re.escape(name)}", arn), (
        f"repositoryArn does not have the documented repository form; {len(arn.split(':'))} fields"
    )

    found = [
        r["repositoryName"] for r in ecr.describe_repositories(repositoryNames=[name])["repositories"]
    ]
    assert found == [name], f"reading the created repository by name returned {found!r}"

    _tags_settle_to(ecr, arn, {"sim2real": CHECK, "note": full})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
