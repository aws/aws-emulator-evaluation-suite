"""query-status-naming-missing-scope-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-status-naming-missing-scope-rejected"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """A workload insights query's status is served only under an existing scope: the same query id
    under a scope id no scope has is refused with ValidationException, while its own scope answers."""
    nfm = ctx.client("networkflowmonitor")
    scope_id = _own_scope(ctx, nfm)

    now = dt.datetime.now(dt.timezone.utc)
    query_id = nfm.start_query_workload_insights_top_contributors(
        scopeId=scope_id,
        startTime=now - dt.timedelta(minutes=30),
        endTime=now,
        metricName="TIMEOUTS",
        destinationCategory="INTRA_AZ",
    )["queryId"]
    assert _UUID.fullmatch(query_id), f"query id is not a lowercase UUID: {len(query_id)} chars"

    def status_under(sid: str) -> str:
        return nfm.get_query_status_workload_insights_top_contributors(scopeId=sid, queryId=query_id)["status"]

    final = _wait_for(lambda: status_under(scope_id),
                      lambda s: s in ("SUCCEEDED", "FAILED", "CANCELED"), timeout_s=600.0)
    assert final == "SUCCEEDED", f"query ended {final!r}, expected 'SUCCEEDED'"

    missing = str(uuid.uuid4())
    while missing == scope_id:
        missing = str(uuid.uuid4())
    refused = _refusal(lambda: status_under(missing))
    assert refused == ("ValidationException", "Specified scope does not exist."), (
        f"status read under a scope id with no scope answered {refused!r}"
    )

    # The refusal is about the scope, not the query: its own scope still serves it.
    control = status_under(scope_id)
    assert control == "SUCCEEDED", f"query read {control!r} under its own scope after the refusal"


def _refusal(call) -> tuple:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _own_scope(ctx, nfm) -> str:
    """Create this account's scope for the run Region and wait for it to finish provisioning."""
    target = {
        "targetIdentifier": {"targetId": {"accountId": ctx.account}, "targetType": "ACCOUNT"},
        "region": ctx.region,
    }
    scope_id = nfm.create_scope(targets=[target], tags={"sim2real": CHECK})["scopeId"]
    ctx.on_cleanup(lambda sid=scope_id: _remove_scope(nfm, sid))
    assert _UUID.fullmatch(scope_id), f"scope id is not a lowercase UUID: {len(scope_id)} chars"
    status = _wait_for(lambda: nfm.get_scope(scopeId=scope_id)["status"],
                       lambda s: s in ("SUCCEEDED", "FAILED"), timeout_s=1200.0)
    assert status == "SUCCEEDED", f"scope provisioning ended {status!r}, expected 'SUCCEEDED'"
    return scope_id


def _remove_scope(nfm, scope_id: str, timeout_s: float = 900.0) -> None:
    """Delete the scope and wait until GetScope no longer finds it."""
    try:
        nfm.delete_scope(scopeId=scope_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            nfm.get_scope(scopeId=scope_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"scope still readable {timeout_s}s after DeleteScope")
        time.sleep(2)


def _wait_for(read, done, timeout_s: float):
    """Read until done(value) holds; raise with the last value when the deadline passes."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no terminal value within {timeout_s}s; last read {value!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
