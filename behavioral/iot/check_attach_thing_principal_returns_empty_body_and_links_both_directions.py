"""attach-thing-principal-returns-empty-body-and-links-both-directions."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-thing-principal-returns-empty-body-and-links-both-directions"
GROUP = "thing-principal"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the resource is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_while_attached(fn, code: str, attempts: int = 8) -> None:
    """Run ``fn`` again with backoff while a detach has not settled and it answers ``code``."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _payload(resp: dict) -> dict:
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _thing_principals(iot, thing: str) -> list:
    out = []
    for page in iot.get_paginator("list_thing_principals_v2").paginate(thingName=thing):
        out.extend(page["thingPrincipalObjects"])
    return out


def _principal_things(iot, principal: str) -> list:
    out = []
    for page in iot.get_paginator("list_principal_things").paginate(principal=principal):
        out.extend(page["things"])
    return out


def _poll(read, want, budget_s: float = 60.0):
    """Read until ``want(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if want(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition never held within {budget_s}s; last read {value!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AttachThingPrincipal answers with an empty body, yet the link is readable from the thing
    (as NON_EXCLUSIVE_THING) and from the certificate, and a repeat attach adds no second link.
    """
    iot = ctx.client("iot")
    thing = ctx.unique_name("sim2real-atp-thing-")

    iot.create_thing(thingName=thing)
    ctx.on_cleanup(
        lambda t=thing: _retry_while_attached(
            lambda: iot.delete_thing(thingName=t), "InvalidRequestException"
        )
    )

    cert = iot.create_keys_and_certificate(setAsActive=False)
    cert_arn, cert_id = cert["certificateArn"], cert["certificateId"]
    ctx.on_cleanup(
        lambda c=cert_id: _retry_while_attached(
            lambda: iot.delete_certificate(certificateId=c), "DeleteConflictException"
        )
    )

    before = _thing_principals(iot, thing)
    assert before == [], f"a new thing already lists principals: {before!r}"

    first = iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(
        _teardown(
            lambda t=thing, p=cert_arn: iot.detach_thing_principal(thingName=t, principal=p),
            "ResourceNotFoundException",
        )
    )
    assert _payload(first) == {}, f"AttachThingPrincipal returned a body: {_payload(first)!r}"

    linked = _poll(lambda: _thing_principals(iot, thing), lambda v: len(v) == 1)
    assert linked[0]["principal"] == cert_arn, (
        f"the thing lists principal {linked[0]['principal']!r}, not the attached certificate"
    )
    assert linked[0]["thingPrincipalType"] == "NON_EXCLUSIVE_THING", (
        f"an attach without a type recorded {linked[0]['thingPrincipalType']!r}, "
        "not NON_EXCLUSIVE_THING"
    )

    things = _poll(lambda: _principal_things(iot, cert_arn), lambda v: thing in v)
    assert things == [thing], f"the certificate lists things {things!r}, expected only {thing!r}"

    again = iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    assert _payload(again) == {}, f"a repeat attach returned a body: {_payload(again)!r}"

    after = _thing_principals(iot, thing)
    assert [p["principal"] for p in after] == [cert_arn], (
        f"after a repeat attach the thing lists {len(after)} principal(s): {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
