"""alias-names-are-case-sensitive."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-names-are-case-sensitive"
GROUP = "aliases"
SERVICES = ["payment-cryptography"]


def _refusal(fn) -> tuple[str, str, dict]:
    """The code, message and extra members ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        extra = {k: v for k, v in exc.response.items() if k not in ("Error", "ResponseMetadata")}
        return err["Code"], err.get("Message", ""), extra
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed(pc, wanted: set) -> set:
    return {a["AliasName"] for page in pc.get_paginator("list_aliases").paginate()
            for a in page["Aliases"] if a["AliasName"] in wanted}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Alias names differing only in letter case are distinct aliases."""
    pc = ctx.client("payment-cryptography")
    mixed = "alias/" + ctx.unique_name("sim2real-PcCase-")
    lower = mixed.lower()

    pc.create_alias(AliasName=mixed)
    ctx.on_cleanup(_teardown(lambda a=mixed: pc.delete_alias(AliasName=a),
                             "ResourceNotFoundException"))
    # The lower-case spelling does not resolve to the mixed-case alias.
    probe = _refusal(lambda: pc.get_alias(AliasName=lower))
    assert probe == ("ResourceNotFoundException", "", {"ResourceId": lower}), (
        f"GetAlias of the lower-case spelling answered {probe!r}"
    )

    # Creating the lower-case spelling is no conflict: it is a second alias.
    twin = pc.create_alias(AliasName=lower)["Alias"]
    ctx.on_cleanup(_teardown(lambda a=lower: pc.delete_alias(AliasName=a),
                             "ResourceNotFoundException"))
    assert twin == {"AliasName": lower}, f"CreateAlias of the lower-case spelling answered {twin!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60.0)))
    names = _listed(pc, {mixed, lower})
    while names != {mixed, lower} and time.monotonic() < deadline:
        time.sleep(2)
        names = _listed(pc, {mixed, lower})
    assert names == {mixed, lower}, f"ListAliases holds {sorted(names)!r} of the two spellings"

    pc.delete_alias(AliasName=lower)
    kept = pc.get_alias(AliasName=mixed)["Alias"]
    assert kept == {"AliasName": mixed}, f"after deleting the twin GetAlias answered {kept!r}"
    gone = _refusal(lambda: pc.get_alias(AliasName=lower))
    assert gone == ("ResourceNotFoundException", "", {"ResourceId": lower}), (
        f"GetAlias of the deleted lower-case alias answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
