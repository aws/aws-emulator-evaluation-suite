"""endpoint-type-edge-to-regional-update-and-private-to-edge-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-type-edge-to-regional-update-and-private-to-edge-rejected"
GROUP = "endpoint-configuration"
SERVICES = ["apigateway"]

_GONE = ("NotFoundException",)


def _with_backoff(fn, attempts: int = 8):
    """Call ``fn``, waiting out only the control plane's per-account rate limit."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(8.0, 1.0 * 2**attempt))
    raise AssertionError("unreachable")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            _with_backoff(undo)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = _with_backoff(fn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _types(ag, api_id: str) -> list[str]:
    return list(ag.get_rest_api(restApiId=api_id)["endpointConfiguration"]["types"])


def _replace_type(ag, api_id: str, current: str, new: str):
    return ag.update_rest_api(
        restApiId=api_id,
        patchOperations=[
            {"op": "replace", "path": f"/endpointConfiguration/types/{current}", "value": new}
        ],
    )


def _settle(ag, api_id: str, want: list[str], budget_s: float = 120.0) -> list[str]:
    """Poll GetRestApi until its endpoint types read ``want``; returns the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _types(ag, api_id)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2.0)


def _create_api(ctx, ag, kind: str) -> str:
    api_id = _with_backoff(
        lambda: ag.create_rest_api(
            name=ctx.unique_name("sim2real-behav-endpoint-"),
            endpointConfiguration={"types": [kind]},
            tags={"sim2real": "endpoint-type"},
        )
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), *_GONE))
    return api_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An EDGE REST API changes to REGIONAL with a replace on /endpointConfiguration/types/EDGE,
    while a PRIVATE API refuses the change to EDGE and keeps PRIVATE, but accepts REGIONAL.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-api-migration.html
    """
    ag = ctx.client("apigateway")

    edge_id = _create_api(ctx, ag, "EDGE")
    assert _types(ag, edge_id) == ["EDGE"], f"a new EDGE API reads {_types(ag, edge_id)!r}"
    updated = _with_backoff(lambda: _replace_type(ag, edge_id, "EDGE", "REGIONAL"))
    assert updated["endpointConfiguration"]["types"] == ["REGIONAL"], (
        f"UpdateRestApi EDGE->REGIONAL answered types {updated['endpointConfiguration']!r}"
    )
    settled = _settle(ag, edge_id, ["REGIONAL"])
    assert settled == ["REGIONAL"], f"GetRestApi after EDGE->REGIONAL reads {settled!r}"

    private_id = _create_api(ctx, ag, "PRIVATE")
    got = _refusal(lambda: _replace_type(ag, private_id, "PRIVATE", "EDGE"))
    want = ("BadRequestException", "Cannot update endpoint from PRIVATE to EDGE")
    assert got == want, f"PRIVATE->EDGE answered {got!r}, expected {want!r}"
    assert _types(ag, private_id) == ["PRIVATE"], (
        f"the refused change still moved the API to {_types(ag, private_id)!r}"
    )

    # The legal neighbour of the refused target: the same API moves to REGIONAL.
    moved = _with_backoff(lambda: _replace_type(ag, private_id, "PRIVATE", "REGIONAL"))
    assert moved["endpointConfiguration"]["types"] == ["REGIONAL"], (
        f"UpdateRestApi PRIVATE->REGIONAL answered {moved['endpointConfiguration']!r}"
    )
    settled = _settle(ag, private_id, ["REGIONAL"])
    assert settled == ["REGIONAL"], f"GetRestApi after PRIVATE->REGIONAL reads {settled!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
