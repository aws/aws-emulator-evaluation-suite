"""stop-data-query-malformed-query-id-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-data-query-malformed-query-id-rejected"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

# A scope takes several minutes to provision.
_SCOPE_BUDGET_S = 1200.0
_MALFORMED_ID = "query-7f3c-not-uuid"
# The service appends "(Service: ..., Request ID: ...) (SDK Attempt Count: n)" to some messages.
_REQUEST_TRAILER = re.compile(r" \(Service: [^)]*\)(?: \(SDK Attempt Count: \d+\))?$")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """StopQueryWorkloadInsightsTopContributorsData refuses a query id that is not a UUID with
    ValidationException naming it, leaving a finished query of the scope SUCCEEDED and readable;
    stopping that finished query by its real id is accepted and does not change its outcome."""
    nfm = ctx.client("networkflowmonitor")
    created = nfm.create_scope(
        targets=[{
            "targetIdentifier": {"targetId": {"accountId": ctx.account}, "targetType": "ACCOUNT"},
            "region": ctx.region,
        }],
        tags={"sim2real": CHECK},
    )
    scope_id = created["scopeId"]
    ctx.on_cleanup(lambda sid=scope_id: _remove_scope(ctx, nfm, sid))
    ready = _poll(ctx, lambda: nfm.get_scope(scopeId=scope_id)["status"],
                  lambda s: s != "IN_PROGRESS", _SCOPE_BUDGET_S)
    assert ready == "SUCCEEDED", f"scope ended {ready!r}, expected SUCCEEDED"

    now = dt.datetime.now(dt.timezone.utc)
    query_id = nfm.start_query_workload_insights_top_contributors_data(
        scopeId=scope_id, startTime=now - dt.timedelta(minutes=30), endTime=now,
        metricName="DATA_TRANSFERRED", destinationCategory="INTER_AZ",
    )["queryId"]
    finished = _poll(ctx, lambda: _data_status(nfm, scope_id, query_id),
                     lambda s: s not in ("QUEUED", "RUNNING"), 300.0)
    assert finished == "SUCCEEDED", f"data query ended {finished!r}, expected SUCCEEDED"

    code, message = _refusal(lambda: nfm.stop_query_workload_insights_top_contributors_data(
        scopeId=scope_id, queryId=_MALFORMED_ID))
    assert (code, message) == ("ValidationException", f"String [{{{_MALFORMED_ID}}}] is not a valid UUID"), (
        f"stop with a non-UUID query id answered {(code, message)!r}"
    )

    after_refusal = _data_status(nfm, scope_id, query_id)
    assert after_refusal == "SUCCEEDED", f"query status after the refused stop is {after_refusal!r}"
    results = nfm.get_query_results_workload_insights_top_contributors_data(scopeId=scope_id, queryId=query_id)
    assert results["unit"] == "Bytes", f"DATA_TRANSFERRED results carry unit {results['unit']!r}"
    assert isinstance(results["datapoints"], list), f"datapoints is {results['datapoints']!r}"

    stopped = nfm.stop_query_workload_insights_top_contributors_data(scopeId=scope_id, queryId=query_id)
    assert stopped["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"stop of the finished query answered {stopped['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    after_stop = _data_status(nfm, scope_id, query_id)
    assert after_stop == "SUCCEEDED", f"a stop after completion moved the query to {after_stop!r}"


def _data_status(nfm, scope_id: str, query_id: str) -> str:
    return nfm.get_query_status_workload_insights_top_contributors_data(scopeId=scope_id, queryId=query_id)["status"]


def _refusal(call) -> tuple[str, str]:
    """The (code, message) of a refused call, the message without its request trailer."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _REQUEST_TRAILER.sub("", err.get("Message", ""))
    raise AssertionError("the call was accepted; a refusal was expected")


def _poll(ctx, read, done, budget_s: float):
    """Read until ``done`` holds, within ``budget_s`` and the check's remaining time."""
    limit = min(budget_s, ctx.time_left() or budget_s)
    deadline = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"still {value!r} after {limit:.0f} s")
        time.sleep(2)


def _remove_scope(ctx, nfm, scope_id: str) -> None:
    """Delete the scope once it is no longer being provisioned, then wait until it is gone."""
    for attempt in range(10):
        try:
            nfm.delete_scope(scopeId=scope_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
            # The scope is still being provisioned; wait for it to settle before deleting.
            _poll(ctx, lambda: nfm.get_scope(scopeId=scope_id)["status"],
                  lambda s: s != "IN_PROGRESS", 120.0)
    try:
        _poll(ctx, lambda: nfm.get_scope(scopeId=scope_id)["status"],
              lambda s: s == "DEACTIVATED", 120.0)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
