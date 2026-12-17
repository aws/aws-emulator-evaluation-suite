"""list-repositories-unknown-sort-order-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-repositories-unknown-sort-order-rejected"
GROUP = "validation"
SERVICES = ["codecommit"]

_ORDER_REFUSED = ("InvalidOrderException", "Valid order values are ascending, descending")


def _own_names(cc, own, order):
    """The check's own repository names, in the order ListRepositories pages them by name."""
    names = []
    for page in cc.get_paginator("list_repositories").paginate(sortBy="repositoryName", order=order):
        names.extend(r["repositoryName"] for r in page["repositories"])
    return [n for n in names if n in own]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _delete_repo(cc, name):
    try:
        cc.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListRepositories sorts by name ascending or descending, and refuses any other order value.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_ListRepositories.html
    """
    cc = ctx.client("codecommit")
    base = ctx.unique_name("sim2real-behav-cclo-")
    first, second = f"{base}-alpha", f"{base}-beta"
    for name in (second, first):
        cc.create_repository(repositoryName=name, tags={"sim2real": base})
        ctx.on_cleanup(lambda n=name: _delete_repo(cc, n))
    own = {first, second}

    # ListRepositories may lag the creates: poll until both repositories are listed.
    deadline = time.monotonic() + 60
    while True:
        ascending = _own_names(cc, own, "ascending")
        if set(ascending) == own or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert ascending == [first, second], f"ascending by name listed {ascending!r}"

    descending = _own_names(cc, own, "descending")
    assert descending == [second, first], f"descending by name listed {descending!r}"

    got = _refusal(lambda: cc.list_repositories(sortBy="repositoryName", order="upward"))
    assert got == _ORDER_REFUSED, f"order 'upward' answered {got!r}, expected {_ORDER_REFUSED!r}"

    again = _own_names(cc, own, "descending")
    assert again == [second, first], f"descending after the refusal listed {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
