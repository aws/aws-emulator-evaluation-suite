"""import-policy-repeated-with-same-client-token-rejected-on-name."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-policy-repeated-with-same-client-token-rejected-on-name"
GROUP = "policies"
SERVICES = ["resiliencehubv2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call, undo):
    """(code, message) of the refusal ``call()`` raises; a success registers ``undo(answer)``
    as a cleanup of what it created, then fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    undo(answer)
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _policies_named(rh, name: str) -> list:
    """The ARNs of this account's policies named ``name``, paged to the end."""
    found, token = [], None
    while True:
        page = rh.list_policies(**({"nextToken": token} if token else {}))
        found.extend(p["policyArn"] for p in page["policySummaries"] if p["name"] == name)
        token = page.get("nextToken")
        if not token:
            return found


def _until(ctx, read, want, what: str):
    """Poll ``read()`` until it equals ``want``; raise naming the last answer when time runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (30.0 if left is None else max(5.0, min(30.0, left - 10.0)))
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ImportPolicy names the new policy after the resiliency policy it imports, so repeating it
    with the same client token is refused with ConflictException and adds no policy.
    """
    rh = ctx.client("resiliencehubv2")
    v1 = ctx.client("resiliencehub")
    def _drop_policy(r):
        """Delete what a request that was expected to be refused created anyway."""
        ctx.on_cleanup(_teardown(lambda a=r["policy"]["policyArn"]: rh.delete_policy(policyArn=a),
                                 "ResourceNotFoundException"))

    name = ctx.unique_name("sim2real-behav-rhv2-imp-")
    seconds = 5400
    targets = {"rtoInSecs": seconds, "rpoInSecs": seconds}
    source = v1.create_resiliency_policy(
        policyName=name, tier="NonCritical",
        policy={"Software": targets, "Hardware": targets, "AZ": targets},
        tags={"sim2real": CHECK},
    )["policy"]["policyArn"]
    ctx.on_cleanup(_teardown(lambda a=source: v1.delete_resiliency_policy(policyArn=a),
                             "ResourceNotFoundException"))
    here = rf"arn:aws(-[a-z]+)*:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:"
    assert re.fullmatch(here + r"resiliency-policy/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        source), "a resiliency policy ARN must be resiliency-policy/<UUID> in this Region and account"
    policy_form = here + rf"policy/{re.escape(name)}:[a-z0-9]{{6}}"

    token = uuid.uuid4().hex
    first = rh.import_policy(v1PolicyArn=source, clientToken=token)["policy"]
    imported = first["policyArn"]
    ctx.on_cleanup(_teardown(lambda a=imported: rh.delete_policy(policyArn=a), "ResourceNotFoundException"))
    assert re.fullmatch(policy_form, imported), (
        "an imported policy ARN must be policy/<source name>:<six-character id> in this Region and account"
    )
    assert first["name"] == name, f"the import must take the source's name {name!r}, got {first['name']!r}"
    assert first["description"] == f"Migrated from {source}", (
        f"the import must name its source in the description, got {first['description']!r}"
    )
    minutes = seconds // 60
    assert first["multiAz"] == {"rtoInMinutes": minutes, "rpoInMinutes": minutes}, (
        f"AZ targets of {seconds} s must import as {minutes} min, got {first.get('multiAz')!r}"
    )

    code, message = _refusal(lambda: rh.import_policy(v1PolicyArn=source, clientToken=token), _drop_policy)
    assert (code, message) == ("ConflictException", f"Policy with name already exists: {name}"), (
        f"repeating the import with its client token answered {code!r}: {message!r}"
    )
    _until(ctx, lambda: _policies_named(rh, name), [imported], "the refused repeat must leave only the first import")
    read = rh.get_policy(policyArn=imported)["policy"]
    assert read["multiAz"] == first["multiAz"], f"the first import changed to {read.get('multiAz')!r}"

    rh.delete_policy(policyArn=imported)
    again = rh.import_policy(v1PolicyArn=source, clientToken=token)["policy"]
    ctx.on_cleanup(_teardown(lambda a=again["policyArn"]: rh.delete_policy(policyArn=a),
                             "ResourceNotFoundException"))
    assert re.fullmatch(policy_form, again["policyArn"]), (
        "the repeated import's ARN must be policy/<source name>:<six-character id> in this Region and account"
    )
    assert again["name"] == name, f"once the name is free the import succeeds, got {again['name']!r}"
    _until(ctx, lambda: _policies_named(rh, name), [again["policyArn"]],
           "after the delete and the repeated import exactly one policy holds the name")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
