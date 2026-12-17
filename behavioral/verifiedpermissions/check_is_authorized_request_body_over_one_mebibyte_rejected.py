"""is-authorized-request-body-over-one-mebibyte-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "is-authorized-request-body-over-one-mebibyte-rejected"
GROUP = "request-limits"
SERVICES = ["verifiedpermissions"]

_MAX_BODY = 1024 * 1024
_SEED_PAD = 16


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises if the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, decision {answer.get('decision')!r}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An authorization request whose body is exactly 1 MiB is evaluated, and one byte more is
    refused as too large, so the size quota bounds the serialized request.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/quotas.html
    """
    avp = ctx.client("verifiedpermissions")
    sent: list[int] = []
    avp.meta.events.register(
        "before-send.verifiedpermissions.IsAuthorized",
        lambda request, **_: sent.append(len(request.body)),
    )
    store = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("sim2real-size-"),
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(_teardown(lambda: avp.delete_policy_store(policyStoreId=store),
                             "ResourceNotFoundException"))

    statement = ('permit(principal == Courier::"pat", action == Action::"upload", '
                 'resource == Bin::"inbox") when { context.note like "*" };')
    policy = avp.create_policy(
        policyStoreId=store, definition={"static": {"statement": statement}}
    )["policyId"]
    ctx.on_cleanup(_teardown(lambda: avp.delete_policy(policyStoreId=store, policyId=policy),
                             "ResourceNotFoundException"))

    def ask(pad: int):
        return avp.is_authorized(
            policyStoreId=store,
            principal={"entityType": "Courier", "entityId": "pat"},
            action={"actionType": "Action", "actionId": "upload"},
            resource={"entityType": "Bin", "entityId": "inbox"},
            context={"contextMap": {"note": {"string": "n" * pad}}},
        )

    # A new policy can take a moment to reach the authorization path.
    deadline = time.monotonic() + 60
    while True:
        try:
            small = ask(_SEED_PAD)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            small = {"decision": None, "error": exc.response["Error"]["Code"]}
        if small["decision"] == "ALLOW" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert small["decision"] == "ALLOW", f"a small request should be allowed, got {small!r}"
    # Each pad character adds one byte to the JSON body, so the envelope size is linear in it.
    envelope = sent[-1] - _SEED_PAD

    at_limit = ask(_MAX_BODY - envelope)
    assert sent[-1] == _MAX_BODY, f"the at-limit body was {sent[-1]} bytes, not {_MAX_BODY}"
    assert at_limit["decision"] == "ALLOW", (
        f"a {_MAX_BODY}-byte request should be evaluated and allowed, got {at_limit!r}")
    assert at_limit["determiningPolicies"] == [{"policyId": policy}], (
        f"the permit should decide the at-limit request, got {at_limit['determiningPolicies']!r}")

    over = _refusal(lambda: ask(_MAX_BODY - envelope + 1))
    assert sent[-1] == _MAX_BODY + 1, f"the over-limit body was {sent[-1]} bytes"
    assert over == ("ValidationException", "Request too large"), (
        f"a request one byte over 1 MiB should be refused as too large, got {over!r}")

    after = ask(_SEED_PAD)
    assert after["decision"] == "ALLOW", (
        f"a small request should still be allowed after the refusal, got {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
