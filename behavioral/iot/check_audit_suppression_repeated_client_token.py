"""audit-suppression-repeated-client-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "audit-suppression-repeated-client-token"
GROUP = "audit"
SERVICES = ["iot"]

_CHECK_NAME = "CONFLICTING_CLIENT_IDS_CHECK"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own(iot, client_id) -> list:
    """Every suppression ListAuditSuppressions holds for ``client_id``, across all pages."""
    found = []
    token = None
    while True:
        kwargs = {"checkName": _CHECK_NAME, "resourceIdentifier": {"clientId": client_id},
                  "maxResults": 250}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_audit_suppressions(**kwargs)
        found.extend(s for s in page["suppressions"]
                     if s["resourceIdentifier"].get("clientId") == client_id)
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAuditSuppression repeated with the same client token and parameters succeeds and
    leaves exactly one suppression, holding the description and duration both calls sent.
    """
    iot = ctx.client("iot")
    client_id = ctx.unique_name()
    ident = {"clientId": client_id}
    token = ctx.unique_name()
    request = dict(checkName=_CHECK_NAME, resourceIdentifier=ident, clientRequestToken=token,
                   suppressIndefinitely=True, description="repeated token")

    iot.create_audit_suppression(**request)
    ctx.on_cleanup(_teardown(
        lambda: iot.delete_audit_suppression(checkName=_CHECK_NAME, resourceIdentifier=ident),
        "ResourceNotFoundException",
    ))
    second = iot.create_audit_suppression(**request)
    assert second["ResponseMetadata"]["HTTPStatusCode"] == 200, f"repeat answered {second!r}"

    deadline = time.monotonic() + 60
    listed = _own(iot, client_id)
    while not listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _own(iot, client_id)
    assert len(listed) == 1, f"expected one suppression for the client id, listing held {listed!r}"
    desc = iot.describe_audit_suppression(checkName=_CHECK_NAME, resourceIdentifier=ident)
    assert desc["description"] == "repeated token", f"description {desc['description']!r}"
    assert desc["suppressIndefinitely"] is True, f"suppressIndefinitely {desc['suppressIndefinitely']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
