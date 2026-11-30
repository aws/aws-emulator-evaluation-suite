"""describe-log-groups-thirteen-digit-account-identifier-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-log-groups-thirteen-digit-account-identifier-rejected"
GROUP = "discovery"
SERVICES = ["logs"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _names(logs, **query) -> list:
    pages = logs.get_paginator("describe_log_groups").paginate(**query)
    return [g["logGroupName"] for page in pages for g in page["logGroups"]]


def _drop_group(logs, name: str) -> None:
    """Delete the group and wait until a prefix read no longer lists it."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for pause in (1, 2, 4, 8, 8):
        if name not in _names(logs, logGroupNamePrefix=name):
            return
        time.sleep(pause)
    raise AssertionError(f"log group {name!r} was still listed after its delete")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeLogGroups with linked accounts finds the caller's group when accountIdentifiers
    holds its 12-digit id, and refuses the same id with one more digit as out of bounds.
    """
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-dlg-acct-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=name: _drop_group(logs, n))

    own = ctx.account
    assert len(own) == 12 and own.isdigit(), f"the caller's account id is not 12 digits: {len(own)}"
    found = _names(
        logs, includeLinkedAccounts=True, accountIdentifiers=[own], logGroupNamePrefix=name
    )
    assert found == [name], f"a 12-digit accountIdentifiers entry listed {found!r}, wanted [{name!r}]"

    long_id = own + "0"
    code, message = _refusal(
        lambda: logs.describe_log_groups(
            includeLinkedAccounts=True, accountIdentifiers=[long_id], logGroupNamePrefix=name
        )
    )
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'accountIdentifiers' failed "
        "to satisfy constraint: Member must satisfy constraint: [Member must have length less "
        "than or equal to 12, Member must have length greater than or equal to 12, Member must "
        "satisfy regular expression pattern: ^\\d{12}$]",
    ), f"a 13-digit accountIdentifiers entry was refused with {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
