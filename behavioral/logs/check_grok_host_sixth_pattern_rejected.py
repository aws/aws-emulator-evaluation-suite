"""grok-host-sixth-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-host-sixth-pattern-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

HOST_CAP = 5
DOMAINS = ["svc.example", "example.com", "lab.test", "example.net", "edge.invalid", "example.org"]


def _host_grok(n: int) -> list[dict]:
    return [{"grok": {"match": " ".join(f"%{{HOST:h{k}}}" for k in range(1, n + 1))}}]


def _code_and_message(call) -> tuple[str, str]:
    """The error ``call`` is refused with; raises when the call goes through."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _remove_log_group(logs, name: str):
    def remove() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return remove


def _query_fields(logs, group: str, names: list[str], around_s: int) -> dict:
    """Poll Logs Insights until one result row holds all ``names``; return it as a dict."""
    for round_no in range(6):
        query_id = logs.start_query(
            logGroupNames=[group], startTime=around_s - 120, endTime=around_s + 600,
            queryString="fields " + ", ".join(names),
        )["queryId"]
        for _ in range(8):
            result = logs.get_query_results(queryId=query_id)
            if result["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert result["status"] == "Complete", f"the query finished as {result['status']!r}"
        for cells in result["results"]:
            row = {c["field"]: c["value"] for c in cells}
            if all(n in row for n in names):
                return row
        # An event becomes queryable shortly after it is ingested.
        time.sleep(min(5 * (round_no + 1), 20))
    raise AssertionError(f"Insights never returned a row with {names!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """One grok match may use HOST at most 5 times: a sixth is refused on put and test with the
    stored transformer left as it was, while five HOST patterns split ingested host names.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-host-")
    stream = "hosts"
    label = group.rsplit("-", 1)[-1]

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_remove_log_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    five = _host_grok(HOST_CAP)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=five)
    current = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert current == five, f"the five-HOST transformer was stored as {current!r}"

    six = _host_grok(HOST_CAP + 1)
    expected = ("InvalidParameterException",
                "Pattern 'HOST' is used more than the allowed limit of 5 times")
    refusal = _code_and_message(
        lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=six))
    assert refusal == expected, f"PutTransformer with six HOST patterns gave {refusal!r}"

    current = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert current == five, f"after the refusal the stored transformer is {current!r}"

    hosts = [f"node{k}-{label}.{DOMAINS[k - 1]}" for k in range(1, HOST_CAP + 2)]
    refusal = _code_and_message(lambda: logs.test_transformer(
        transformerConfig=six, logEventMessages=[" ".join(hosts)]))
    assert refusal == expected, f"TestTransformer with six HOST patterns gave {refusal!r}"

    sent_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": sent_ms, "message": " ".join(hosts[:HOST_CAP])}],
    )
    names = [f"h{k}" for k in range(1, HOST_CAP + 1)]
    row = _query_fields(logs, group, names, sent_ms // 1000)
    seen = [row[n] for n in names]
    assert seen == hosts[:HOST_CAP], f"the parsed host names were {seen!r}, sent {hosts[:HOST_CAP]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
