"""list-tags-for-resource-wildcard-suffixed-arn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-resource-wildcard-suffixed-arn-rejected"
GROUP = "tagging"
SERVICES = ["logs"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_group(logs, name: str) -> None:
    """Delete the group and wait until a prefix read no longer lists it."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for pause in (1, 2, 4, 8, 8):
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if not any(g["logGroupName"] == name for g in found):
            return
        time.sleep(pause)
    raise AssertionError(f"log group {name!r} was still listed after its delete")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTagsForResource refuses the `:*`-suffixed ARN DescribeLogGroups publishes as `arn`,
    whose `*` is outside the resourceArn pattern, and answers the bare `logGroupArn` with the tags.
    """
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-ltfr-star-")
    labels = {"sim2real": CHECK, "tier": "gold"}

    logs.create_log_group(logGroupName=name, tags=labels)
    ctx.on_cleanup(lambda n=name: _drop_group(logs, n))

    listed = [
        g
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
        for g in page["logGroups"]
        if g["logGroupName"] == name
    ]
    assert len(listed) == 1, f"expected one group named {name!r}, DescribeLogGroups gave {listed!r}"
    bare_arn = listed[0]["logGroupArn"]
    star_arn = listed[0]["arn"]
    want_bare = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{name}"
    assert bare_arn == want_bare, f"logGroupArn has the wrong shape: {bare_arn!r}"
    assert star_arn == bare_arn + ":*", f"arn is not logGroupArn plus ':*': {star_arn!r}"

    # Legal neighbour first: the same ARN without the wildcard suffix.
    seen = logs.list_tags_for_resource(resourceArn=bare_arn)["tags"]
    assert seen == labels, f"ListTagsForResource on logGroupArn returned {seen!r}, wanted {labels!r}"

    code, message = _refusal(lambda: logs.list_tags_for_resource(resourceArn=star_arn))
    assert (code, message) == ("ValidationException", "Invalid resourceArn"), (
        f"the wildcard-suffixed ARN was refused with {code!r}: {message!r}"
    )

    # The refusal is about the input alone: the group still carries every tag.
    again = logs.list_tags_for_resource(resourceArn=bare_arn)["tags"]
    assert again == labels, f"tags after the refused call were {again!r}, wanted {labels!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
