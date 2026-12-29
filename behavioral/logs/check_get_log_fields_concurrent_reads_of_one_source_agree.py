"""get-log-fields-concurrent-reads-of-one-source-agree."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-log-fields-concurrent-reads-of-one-source-agree"
GROUP = "field-discovery"
SERVICES = ["logs"]

_READERS = 5
_SOURCE = {"dataSourceName": "aws_cloudtrail", "dataSourceType": "management"}


def _outcome(logs) -> tuple:
    """('ok', sorted field names) for an answer, ('error', code, message) for a refusal."""
    try:
        fields = logs.get_log_fields(**_SOURCE)["logFields"]
    except ClientError as exc:
        return ("error", exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    return ("ok", tuple(sorted(f["logFieldName"] for f in fields)))


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Concurrent GetLogFields reads of one data source are never aborted as conflicting updates:
    every reader gets the same non-empty field list that a lone read returns.
    """
    logs = ctx.client("logs")

    alone = _outcome(logs)
    assert alone[0] == "ok", f"a single GetLogFields read was refused: {alone!r}"
    assert alone[1], "a single GetLogFields read returned no fields"
    assert len(set(alone[1])) == len(alone[1]), f"the field list repeats a name: {alone[1]!r}"

    with ThreadPoolExecutor(max_workers=_READERS) as pool:
        outcomes = list(pool.map(lambda _: _outcome(logs), range(_READERS)))
    refused = [o for o in outcomes if o[0] != "ok"]
    assert refused == [], f"{len(refused)} of {_READERS} concurrent reads were refused: {refused!r}"
    differing = [o[1] for o in outcomes if o[1] != alone[1]]
    assert differing == [], (
        f"{len(differing)} concurrent reads listed other fields than the lone read: {differing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
