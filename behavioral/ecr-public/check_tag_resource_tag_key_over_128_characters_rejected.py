"""tag-resource-tag-key-over-128-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-tag-key-over-128-characters-rejected"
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


def _await_tags(ecr, arn, wanted, budget_s=60.0):
    """Poll the repository's tag map until it equals ``wanted``; raise with what was last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}
        if seen == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"tag map stayed {seen!r}, expected {wanted!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a 129-character key with InvalidParameterException and adds nothing
    to the repository, while a 128-character key in the next call is stored.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-ecrpub-tagres-key-").lower()
    repo = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_drop_repository(ecr, name))
    arn = repo["repositoryArn"]
    assert re.fullmatch(rf"arn:[^:]+:ecr-public::{ctx.account}:repository/{re.escape(name)}", arn), (
        f"repositoryArn is not arn:<partition>:ecr-public::<account>:repository/<name>; {len(arn.split(':'))} fields"
    )
    _await_tags(ecr, arn, {"sim2real": CHECK})

    rejected_key = "t" * (KEY_LIMIT + 1)
    got = _refusal(
        lambda: ecr.tag_resource(resourceArn=arn, tags=[{"Key": rejected_key, "Value": "x"}])
    )
    expected = (
        "InvalidParameterException",
        "Invalid parameter at 'tags.1.member.key' failed to satisfy constraint: "
        f"'Member must have length less than or equal to {KEY_LIMIT}'",
    )
    assert got == expected, f"TagResource with a {len(rejected_key)}-character key gave {got!r}, expected {expected!r}"

    accepted_key = "t" * KEY_LIMIT
    ecr.tag_resource(resourceArn=arn, tags=[{"Key": accepted_key, "Value": "x"}])
    # The accepted write is visible, and the refused one never joined it.
    _await_tags(ecr, arn, {"sim2real": CHECK, accepted_key: "x"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
