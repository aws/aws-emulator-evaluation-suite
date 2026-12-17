"""detach-thing-principal-answers-empty-object-and-unlinks-both-ways."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detach-thing-principal-answers-empty-object-and-unlinks-both-ways"
GROUP = "thing-principals"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(read, want, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until it equals ``want``; the attachment graph converges asynchronously."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} stayed {got!r}, expected {want!r} within {budget_s}s")
        time.sleep(2)


def _principals_of(iot, thing: str) -> list[str]:
    found: list[str] = []
    for page in iot.get_paginator("list_thing_principals").paginate(thingName=thing):
        found.extend(page["principals"])
    return found


def _things_of(iot, principal: str) -> list[str]:
    found: list[str] = []
    for page in iot.get_paginator("list_principal_things").paginate(principal=principal):
        found.extend(page["things"])
    return found


def _things_marked(iot, mark: str) -> list[str]:
    """Names of the things whose ``runmark`` attribute equals ``mark``, across every page."""
    found: list[str] = []
    pages = iot.get_paginator("list_things").paginate(attributeName="runmark", attributeValue=mark)
    for page in pages:
        found.extend(t["thingName"] for t in page["things"])
    return found


def _delete_cert(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DetachThingPrincipal answers 200 with an empty JSON object, and the link then leaves
    both the thing's principal list and the principal's thing list, freeing the thing for delete.
    """
    iot = ctx.client("iot")
    thing = ctx.unique_name("sim2real-detach-")

    iot.create_thing(thingName=thing, attributePayload={"attributes": {"runmark": thing}})
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    cert = iot.create_keys_and_certificate(setAsActive=False)
    cert_arn, cert_id = cert["certificateArn"], cert["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _delete_cert(iot, cert_id), "ResourceNotFoundException"))

    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(_teardown(
        lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn),
        "ResourceNotFoundException",
    ))
    _settle(lambda: _principals_of(iot, thing), [cert_arn], "the thing's principals after attach")
    _settle(lambda: _things_of(iot, cert_arn), [thing], "the certificate's things after attach")

    wire: dict = {}

    def _capture(http_response, parsed, **_):
        wire["status"] = http_response.status_code
        wire["body"] = http_response.content
        wire["fields"] = sorted(k for k in parsed if k != "ResponseMetadata")

    iot.meta.events.register(
        "after-call.iot.DetachThingPrincipal", _capture, unique_id=f"{CHECK}-capture"
    )
    try:
        iot.detach_thing_principal(thingName=thing, principal=cert_arn)
    finally:
        iot.meta.events.unregister(
            "after-call.iot.DetachThingPrincipal", unique_id=f"{CHECK}-capture"
        )

    assert wire.get("status") == 200, f"DetachThingPrincipal answered HTTP {wire.get('status')!r}"
    body = wire.get("body") or b""
    assert body.strip() and json.loads(body) == {}, (
        f"DetachThingPrincipal returned a body of {len(body)} byte(s): {body[:200]!r}, "
        f"expected the empty JSON object {{}}"
    )
    assert wire.get("fields") == [], f"the parsed response carried fields {wire.get('fields')!r}"

    _settle(lambda: _principals_of(iot, thing), [], "the thing's principals after detach")
    _settle(lambda: _things_of(iot, cert_arn), [], "the certificate's things after detach")

    _settle(lambda: _things_marked(iot, thing), [thing], "ListThings by the thing's attribute")
    iot.delete_thing(thingName=thing)
    _settle(lambda: _things_marked(iot, thing), [], "ListThings by attribute after the delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
