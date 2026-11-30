"""stop-query-monitor-top-contributors-non-uuid-query-id-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-query-monitor-top-contributors-non-uuid-query-id-rejected"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

# The service appends "(Service: ..., Status Code: ..., Request ID: ...) (SDK Attempt Count: n)"
# to some messages; only that tail changes from one request to the next.
_PER_REQUEST_TAIL = re.compile(
    r" \(Service: \w+, Status Code: \d{3}, Request ID: [0-9A-Za-z-]+\)(?: \(SDK Attempt Count: \d+\))?$"
)


def _refusal(call):
    """(code, message without its per-request tail) of the error ``call`` raises; success raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), _PER_REQUEST_TAIL.sub("", err.get("Message") or "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the stop was expected to be refused but was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopQueryMonitorTopContributors accepts a well-formed UUID query id but refuses a short id, 32 hex
    digits plus one more character, and a dashed 36-character id with a non-hex digit, each with
    ValidationException quoting the id.
    """
    nfm = ctx.client("networkflowmonitor")
    monitor = ctx.unique_name("sim2real-nfm-stopq-")

    # Legal neighbour: the same monitor name with a query id in UUID form is accepted.
    accepted = nfm.stop_query_monitor_top_contributors(monitorName=monitor, queryId=str(uuid.uuid4()))
    status = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a stop with a UUID query id answered HTTP {status!r}, expected 200"

    bad_id = "q" + uuid.uuid4().hex[:12]
    got = _refusal(lambda: nfm.stop_query_monitor_top_contributors(monitorName=monitor, queryId=bad_id))
    want = ("ValidationException", f"String [{{{bad_id}}}] is not a valid UUID")
    assert got == want, f"a non-UUID query id was refused with {got!r}, expected {want!r}"

    # The 32 hex digits of a UUID without its dashes, followed by one non-hex character.
    undashed = uuid.uuid4().hex
    got = _refusal(lambda: nfm.stop_query_monitor_top_contributors(monitorName=monitor, queryId=undashed + "z"))
    want = ("ValidationException", f"String [{{{undashed}z}}] is not a valid UUID")
    assert got == want, f"a 33-character non-UUID id was refused with {got!r}, expected {want!r}"

    # UUID length and dash positions, but the last digit is not hex: the form is checked, not the length.
    non_hex = str(uuid.uuid4())[:-1] + "z"
    got = _refusal(lambda: nfm.stop_query_monitor_top_contributors(monitorName=monitor, queryId=non_hex))
    want = ("ValidationException", f"String [{{{non_hex}}}] is not a valid UUID")
    assert got == want, f"a dashed 36-character id with a non-hex digit was refused with {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
