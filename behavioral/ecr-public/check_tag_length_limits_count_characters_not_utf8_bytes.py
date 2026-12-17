"""tag-length-limits-count-characters-not-utf8-bytes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-length-limits-count-characters-not-utf8-bytes"
GROUP = "tag-limits"
SERVICES = ["ecr-public"]

KEY_LIMIT = 128
VALUE_LIMIT = 256
# Two bytes in UTF-8, one character: a limit counted in bytes would refuse half the length.
WIDE = "é"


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


def _tag_state(ecr, arn, wanted, budget_s=60.0):
    """Poll until the repository's tag map equals ``wanted``; raise quoting the last map read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}
        if seen == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"tag map read {seen!r}, expected {wanted!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tag key and value limits count characters: a 128-character key and 256-character value of
    two-byte characters are stored intact, while one more character is refused InvalidParameterException.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-ecrpub-tagwide-").lower()
    repo = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_drop_repository(ecr, name))
    assert repo["repositoryName"] == name, f"CreateRepository answered the name {repo['repositoryName']!r}"
    arn = repo["repositoryArn"]
    assert re.fullmatch(rf"arn:[^:]+:ecr-public::{ctx.account}:repository/{re.escape(name)}", arn), (
        f"repositoryArn is not arn:<partition>:ecr-public::<account>:repository/<name>; {len(arn.split(':'))} fields"
    )

    key = WIDE * KEY_LIMIT
    value = WIDE * VALUE_LIMIT
    ecr.tag_resource(resourceArn=arn, tags=[{"Key": key, "Value": value}])
    _tag_state(ecr, arn, {"sim2real": CHECK, key: value})

    got = _refusal(
        lambda: ecr.tag_resource(resourceArn=arn, tags=[{"Key": key + WIDE, "Value": "v"}])
    )
    expected = (
        "InvalidParameterException",
        "Invalid parameter at 'tags.1.member.key' failed to satisfy constraint: "
        f"'Member must have length less than or equal to {KEY_LIMIT}'",
    )
    assert got == expected, f"a {KEY_LIMIT + 1}-character two-byte key gave {got!r}, expected {expected!r}"

    got = _refusal(
        lambda: ecr.tag_resource(resourceArn=arn, tags=[{"Key": "wide", "Value": value + WIDE}])
    )
    expected = (
        "InvalidParameterException",
        "Invalid parameter at 'tags.1.member.value' failed to satisfy constraint: "
        f"'Member must have length less than or equal to {VALUE_LIMIT}'",
    )
    assert got == expected, f"a {VALUE_LIMIT + 1}-character two-byte value gave {got!r}, expected {expected!r}"

    # Neither refused write added anything beside the stored pair.
    _tag_state(ecr, arn, {"sim2real": CHECK, key: value})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
