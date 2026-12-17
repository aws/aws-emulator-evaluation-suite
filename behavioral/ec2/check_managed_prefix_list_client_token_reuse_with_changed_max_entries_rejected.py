"""managed-prefix-list-client-token-reuse-with-changed-max-entries-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-prefix-list-client-token-reuse-with-changed-max-entries-rejected"
GROUP = "idempotency"
SERVICES = ["ec2"]

_MISMATCH_MESSAGE = "The specified client token was already used in a previous request."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the create to be refused, it returned {answer!r}")


def _lists_named(ec2, name: str) -> dict[str, int]:
    """``{id: MaxEntries}`` of every prefix list carrying ``name``, across all pages."""
    pages = ec2.get_paginator("describe_managed_prefix_lists").paginate(
        Filters=[{"Name": "prefix-list-name", "Values": [name]}]
    )
    return {pl["PrefixListId"]: pl["MaxEntries"] for page in pages for pl in page["PrefixLists"]}


def _until(read, done, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reusing a CreateManagedPrefixList ClientToken with a different MaxEntries is refused as an
    idempotency parameter mismatch and creates nothing; the same request under a fresh token succeeds.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-pl-mismatch-")
    token = ctx.unique_name("sim2real-tok-")
    tag_spec = [{"ResourceType": "prefix-list", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    def create(max_entries: int, client_token: str):
        return ec2.create_managed_prefix_list(
            PrefixListName=name, MaxEntries=max_entries, AddressFamily="IPv4",
            ClientToken=client_token, TagSpecifications=tag_spec,
        )

    first_id = create(2, token)["PrefixList"]["PrefixListId"]
    ctx.on_cleanup(_teardown(
        lambda pid=first_id: ec2.delete_managed_prefix_list(PrefixListId=pid),
        "InvalidPrefixListID.NotFound",
    ))
    assert re.fullmatch(r"pl-[0-9a-f]{8,17}", first_id), f"prefix list id {first_id!r} is malformed"
    _until(lambda: _lists_named(ec2, name), lambda got: first_id in got,
           "the first list visible by name")

    code, message = _refusal(lambda: create(4, token))
    assert (code, message) == ("IdempotentParameterMismatch", _MISMATCH_MESSAGE), (
        f"reusing the token with MaxEntries 4 answered {code!r}: {message!r}"
    )

    after_refusal = _lists_named(ec2, name)
    assert after_refusal == {first_id: 2}, (
        f"after the refused create, lists named {name!r} are {after_refusal!r}; "
        "expected only the first list, still at MaxEntries 2"
    )

    # The legal neighbour: the changed request under its own token is accepted.
    fresh = create(4, ctx.unique_name("sim2real-tok-"))["PrefixList"]
    fresh_id = fresh["PrefixListId"]
    ctx.on_cleanup(_teardown(
        lambda pid=fresh_id: ec2.delete_managed_prefix_list(PrefixListId=pid),
        "InvalidPrefixListID.NotFound",
    ))
    assert fresh_id != first_id and fresh["MaxEntries"] == 4, (
        f"the fresh-token create answered id {fresh_id!r} with MaxEntries {fresh['MaxEntries']!r}"
    )
    both = _until(lambda: _lists_named(ec2, name), lambda got: fresh_id in got,
                  "the fresh-token list visible by name")
    assert both == {first_id: 2, fresh_id: 4}, (
        f"lists named {name!r} are {both!r}, expected the first at 2 and the fresh one at 4"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
