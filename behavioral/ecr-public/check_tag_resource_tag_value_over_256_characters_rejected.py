"""tag-resource-tag-value-over-256-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-tag-value-over-256-characters-rejected"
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


def _tags_become(ecr, arn, wanted, budget_s=60.0):
    """Read ListTagsForResource until the map equals ``wanted``; raise quoting the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}
        if seen == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"tags read {seen!r}; they never became {wanted!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource refuses to overwrite a tag with a 257-character value (InvalidParameterException),
    keeping the old value; a 256-character value then replaces it intact.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-ecrpub-tagres-val-").lower()
    repo = ecr.create_repository(
        repositoryName=name,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "label", "Value": "original"}],
    )["repository"]
    ctx.on_cleanup(_drop_repository(ecr, name))
    arn = repo["repositoryArn"]
    assert re.fullmatch(rf"arn:[^:]+:ecr-public::{ctx.account}:repository/{re.escape(name)}", arn), (
        f"repositoryArn is not arn:<partition>:ecr-public::<account>:repository/<name>; {len(arn.split(':'))} fields"
    )
    _tags_become(ecr, arn, {"sim2real": CHECK, "label": "original"})

    # Varied characters so a target that truncates or pads the value is caught.
    unit = "0123456789ABCDEFghijklmnopqrstuv"
    longest = (unit * (VALUE_LIMIT // len(unit) + 1))[:VALUE_LIMIT]
    got = _refusal(
        lambda: ecr.tag_resource(resourceArn=arn, tags=[{"Key": "label", "Value": longest + "!"}])
    )
    expected = (
        "InvalidParameterException",
        "Invalid parameter at 'tags.1.member.value' failed to satisfy constraint: "
        f"'Member must have length less than or equal to {VALUE_LIMIT}'",
    )
    assert got == expected, f"TagResource with a {VALUE_LIMIT + 1}-character value gave {got!r}, expected {expected!r}"

    _tags_become(ecr, arn, {"sim2real": CHECK, "label": "original"})

    ecr.tag_resource(resourceArn=arn, tags=[{"Key": "label", "Value": longest}])
    _tags_become(ecr, arn, {"sim2real": CHECK, "label": longest})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
