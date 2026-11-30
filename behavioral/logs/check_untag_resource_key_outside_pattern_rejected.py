"""untag-resource-key-outside-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-key-outside-pattern-rejected"
GROUP = "validation"
SERVICES = ["logs"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _tags_until(logs, arn: str, want: dict) -> dict:
    """ListTagsForResource for ``arn``, polled until it equals ``want`` or 60 s pass."""
    deadline = time.monotonic() + 60
    while True:
        seen = logs.list_tags_for_resource(resourceArn=arn)["tags"]
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(3)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource refuses a key holding a character outside the tag-key pattern and removes
    nothing from that request, while the same request without that key removes its tag.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-untagpat-")
    start = {"sim2real": CHECK, "team:owner": "ops", "retire-me": "soon"}

    logs.create_log_group(logGroupName=group, tags=start)
    ctx.on_cleanup(_drop_group(logs, group))
    listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    arns = [g["logGroupArn"] for g in listed if g["logGroupName"] == group]
    assert len(arns) == 1, f"DescribeLogGroups found {len(arns)} groups named as created"
    arn = arns[0]
    assert arn.endswith(f":{ctx.account}:log-group:{group}"), "logGroupArn does not name the group"

    seen = _tags_until(logs, arn, start)
    assert seen == start, f"the new group carries tags {seen!r}, expected {start!r}"

    got = _refusal(lambda: logs.untag_resource(resourceArn=arn, tagKeys=["retire-me", "retire*me"]))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'tagKeys' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to 128, "
        "Member must have length greater than or equal to 1, "
        "Member must satisfy regular expression pattern: ^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]+)$]",
    ), f"a key with '*' gave {got!r}"

    after_refusal = logs.list_tags_for_resource(resourceArn=arn)["tags"]
    assert after_refusal == start, (
        f"the refused request still changed the tags to {after_refusal!r}; expected {start!r}"
    )

    logs.untag_resource(resourceArn=arn, tagKeys=["retire-me"])
    remaining = {"sim2real": CHECK, "team:owner": "ops"}
    seen = _tags_until(logs, arn, remaining)
    assert seen == remaining, f"after removing retire-me the tags are {seen!r}, expected {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
