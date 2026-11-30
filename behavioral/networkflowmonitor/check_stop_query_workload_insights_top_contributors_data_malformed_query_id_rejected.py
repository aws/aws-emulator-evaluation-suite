"""stop-query-workload-insights-top-contributors-data-malformed-query-id-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-query-workload-insights-top-contributors-data-malformed-query-id-rejected"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

# Some of this service's messages end in a "(Service: ..., Request ID: ...)" tail that differs
# on every request; it is cut before the message is compared.
_TAIL = re.compile(r" \(Service: \w+, Status Code: \d{3}, Request ID: [0-9A-Za-z-]+\)( \(SDK Attempt Count: \d+\))?$")


def _code_and_message(fn):
    """The refusal ``fn`` raises as (code, message); an accepted call is an assertion failure."""
    try:
        reply = fn()
    except ClientError as exc:
        body = exc.response["Error"]
        return body.get("Code"), _TAIL.sub("", body.get("Message") or "")
    reply.pop("ResponseMetadata", None)
    raise AssertionError(f"StopQueryWorkloadInsightsTopContributorsData with a malformed query id was accepted: {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopQueryWorkloadInsightsTopContributorsData checks that the query id is a UUID: a malformed id is refused with
    ValidationException quoting it, while a UUID-shaped id in the same request is accepted. A 36-character id with
    dashes at the UUID positions and one non-hex digit is refused the same way, so the form is checked, not the length.
    """
    nfm = ctx.client("networkflowmonitor")
    scope_id = str(uuid.uuid4())

    ok = nfm.stop_query_workload_insights_top_contributors_data(scopeId=scope_id, queryId=str(uuid.uuid4()))
    code = ok["ResponseMetadata"]["HTTPStatusCode"]
    assert code == 200, f"StopQueryWorkloadInsightsTopContributorsData with a UUID query id answered HTTP {code!r}, expected 200"

    malformed = ctx.unique_name("sim2real-nfm-q-")
    seen = _code_and_message(lambda: nfm.stop_query_workload_insights_top_contributors_data(scopeId=scope_id, queryId=malformed))
    expected = ("ValidationException", "String [{" + malformed + "}] is not a valid UUID")
    assert seen == expected, f"malformed query id refusal was {seen!r}, expected {expected!r}"

    non_hex = str(uuid.uuid4())[:-1] + "z"
    seen = _code_and_message(lambda: nfm.stop_query_workload_insights_top_contributors_data(scopeId=scope_id, queryId=non_hex))
    expected = ("ValidationException", "String [{" + non_hex + "}] is not a valid UUID")
    assert seen == expected, f"dashed 36-character query id with a non-hex digit was refused with {seen!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
