"""create-rule-reused-client-token-with-changed-configuration-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-rule-reused-client-token-with-changed-configuration-rejected"
GROUP = "idempotency"
SERVICES = ["network-security-manager"]

SETTLE_READS = 4
SETTLE_GAP_S = 5.0

EXPECTED_CODE = "ValidationException"
EXPECTED_MESSAGE = (
    "The clientToken was already used for a different request. Use a new clientToken for a new "
    "request, or resend the original request unchanged."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call, adopt):
    """``(code, message)`` of the error ``call`` raises; a success is adopted, then fails."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    adopt(answer)
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _rules_named(nsm, name: str, ctx) -> dict:
    """``{ruleId: ruleArn}`` for every listed rule called ``name``."""
    out, token = {}, None
    while True:
        page = nsm.list_rules(**({"nextToken": token} if token else {}))
        out.update({r["ruleId"]: r["ruleArn"] for r in page["rules"] if r["ruleName"] == name})
        token = page.get("nextToken")
        if not token:
            return out
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError("ran out of time paging ListRules")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A clientToken already spent on one CreateRule is refused with ValidationException when it
    comes back with a different configuration, and no rule is created for the changed request.

    Reference: https://docs.aws.amazon.com/network-security-manager/latest/APIReference/API_CreateRule.html
    """
    nsm = ctx.client("network-security-manager")
    name = ctx.unique_name("sim2real-behav-nsm-tokmis-")
    token = ctx.unique_name("sim2real-tokmis-")

    def body(action: str, client_token: str) -> dict:
        return {
            "ruleName": name,
            "firewallType": "WAF",
            "ruleType": "CONFIGURATION",
            "configuration": {"DefaultAction": {action: {}}},
            "isPublished": True,
            "clientToken": client_token,
        }

    first = nsm.create_rule(**body("Allow", token))
    ctx.on_cleanup(
        _teardown(
            lambda a=first["ruleArn"]: nsm.delete_rule(ruleIdentifier=a),
            "ResourceNotFoundException",
        )
    )
    assert first["configuration"] == {"DefaultAction": {"Allow": {}}}, (
        f"the first create answered configuration {first['configuration']!r}"
    )

    def adopt(answer: dict) -> None:
        ctx.on_cleanup(
            _teardown(
                lambda a=answer["ruleArn"]: nsm.delete_rule(ruleIdentifier=a),
                "ResourceNotFoundException",
            )
        )

    got = _refusal(lambda: nsm.create_rule(**body("Block", token)), adopt)
    assert got == (EXPECTED_CODE, EXPECTED_MESSAGE), (
        f"reusing the token with another configuration answered {got!r}, "
        f"expected {(EXPECTED_CODE, EXPECTED_MESSAGE)!r}"
    )

    kept = nsm.get_rule(ruleIdentifier=first["ruleArn"])
    assert kept["configuration"] == {"DefaultAction": {"Allow": {}}} and kept["version"] == "1", (
        f"the original rule now reads {kept['configuration']!r} at version {kept['version']!r}"
    )

    # Legal neighbour: the same changed request under a fresh token is accepted.
    fresh = nsm.create_rule(**body("Block", ctx.unique_name("sim2real-tokfresh-")))
    ctx.on_cleanup(
        _teardown(
            lambda a=fresh["ruleArn"]: nsm.delete_rule(ruleIdentifier=a),
            "ResourceNotFoundException",
        )
    )
    assert fresh["ruleId"] != first["ruleId"], "a fresh token answered the original rule"
    assert fresh["configuration"] == {"DefaultAction": {"Block": {}}}, (
        f"the fresh-token create answered configuration {fresh['configuration']!r}"
    )

    # The listing settles on exactly the two accepted creates; the refused one left nothing.
    wanted = {first["ruleId"], fresh["ruleId"]}
    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 900.0) - 60))
    listed = _rules_named(nsm, name, ctx)
    while not wanted <= set(listed):
        if time.monotonic() > deadline:
            raise AssertionError(f"ListRules never listed both accepted rules; saw {len(listed)}")
        time.sleep(2)
        listed = _rules_named(nsm, name, ctx)
    # Keep reading over a settle window so a rule stored late for the refused request shows.
    reads = [listed]
    for _ in range(SETTLE_READS):
        time.sleep(SETTLE_GAP_S)
        reads.append(_rules_named(nsm, name, ctx))
    accepted = {first["ruleArn"], fresh["ruleArn"]}
    for extra_arn in {a for r in reads for a in r.values()} - accepted:
        ctx.on_cleanup(
            _teardown(
                lambda a=extra_arn: nsm.delete_rule(ruleIdentifier=a), "ResourceNotFoundException"
            )
        )
    assert all(set(r) == wanted for r in reads), (
        f"ListRules held {[len(r) for r in reads]!r} rules with this name over "
        f"{SETTLE_READS + 1} reads, expected the 2 accepted creates every time"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
