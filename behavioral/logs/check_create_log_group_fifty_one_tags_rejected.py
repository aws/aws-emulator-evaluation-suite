"""create-log-group-fifty-one-tags-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-log-group-fifty-one-tags-rejected"
GROUP = "tagging"
SERVICES = ["logs"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _groups_named(logs, name: str) -> list:
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
    return [g for page in pages for g in page["logGroups"] if g["logGroupName"] == name]


def _drop_group(logs, name: str) -> None:
    """Delete the group and wait until a prefix read no longer lists it."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for pause in (1, 2, 4, 8, 8):
        if not _groups_named(logs, name):
            return
        time.sleep(pause)
    raise AssertionError(f"log group {name!r} was still listed after its delete")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateLogGroup refuses 51 tags and creates nothing, while the same name with 50 tags
    is created carrying all 50, so the bound is exactly the 50-entry tag map limit.
    """
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-clg-tags-")
    at_limit = {"sim2real": CHECK}
    at_limit.update({f"k{i:02d}": f"v{i:02d}" for i in range(49)})
    over_limit = dict(at_limit, k49="v49")
    assert (len(at_limit), len(over_limit)) == (50, 51), "tag maps were built with the wrong sizes"

    # The refused create is registered for teardown too, in case a target accepts it.
    ctx.on_cleanup(lambda n=name: _drop_group(logs, n))
    code, message = _refusal(lambda: logs.create_log_group(logGroupName=name, tags=over_limit))
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member "
        "must have length less than or equal to 50",
    ), f"CreateLogGroup with 51 tags was refused with {code!r}: {message!r}"
    assert _groups_named(logs, name) == [], "the refused CreateLogGroup still left a log group"

    logs.create_log_group(logGroupName=name, tags=at_limit)
    created = _groups_named(logs, name)
    assert len(created) == 1, f"the 50-tag create left {len(created)} groups named {name!r}"
    stored = logs.list_tags_for_resource(resourceArn=created[0]["logGroupArn"])["tags"]
    assert stored == at_limit, (
        f"the group holds {len(stored)} tags, wanted the 50 sent; missing "
        f"{sorted(set(at_limit) - set(stored))!r}, extra {sorted(set(stored) - set(at_limit))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
