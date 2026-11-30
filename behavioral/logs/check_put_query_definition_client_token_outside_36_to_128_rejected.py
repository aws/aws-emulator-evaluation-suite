"""put-query-definition-client-token-outside-36-to-128-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-query-definition-client-token-outside-36-to-128-rejected"
GROUP = "query-definitions"
SERVICES = ["logs"]

_RAW = Config(parameter_validation=False)
_QUERY = "fields @timestamp, @message | sort @timestamp desc | limit 5"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


_CLAUSE = "Value at 'clientToken' failed to satisfy constraint: Member must "
_PATTERN = _CLAUSE + "satisfy regular expression pattern: \\S{36,128}"
_LENGTH_MIN = _CLAUSE + "have length greater than or equal to 36"
_LENGTH_MAX = _CLAUSE + "have length less than or equal to 128"


def _forget(logs, definition_id: str) -> None:
    try:
        logs.delete_query_definition(queryDefinitionId=definition_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _ids_named(logs, prefix: str) -> dict:
    """queryDefinitionId -> name for every saved query whose name starts with ``prefix``."""
    found, token = {}, None
    while True:
        kwargs = {"queryDefinitionNamePrefix": prefix, "maxResults": 1000}
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_query_definitions(**kwargs)
        for d in page.get("queryDefinitions", []):
            found[d["queryDefinitionId"]] = d["name"]
        token = page.get("nextToken")
        if not token:
            return found


def _until_listed(logs, prefix: str, want: set) -> dict:
    """Poll the listing until it holds ``want``: a new saved query may be listed late."""
    deadline = time.monotonic() + 60
    while True:
        found = _ids_named(logs, prefix)
        if want <= set(found):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"saved queries never listed; listing held {sorted(found)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutQueryDefinition takes a clientToken of 36 to 128 characters: 35 and 129 are refused and
    save nothing, while tokens of exactly 36 and 128 characters each save a query definition.
    """
    logs = ctx.client("logs", config=_RAW)
    prefix = ctx.unique_name("sim2real-qdtok-")

    def put(suffix: str, token: str):
        return logs.put_query_definition(
            name=f"{prefix}-{suffix}", queryString=_QUERY, clientToken=token
        )

    # AWS lists the two violated constraints in either order; the expectation follows its order.
    short = _refusal(lambda: put("short", "s" * 35))
    one, two = sorted([_LENGTH_MIN, _PATTERN], key=short[1].find)
    assert short == (
        "InvalidParameterException",
        f"2 validation errors detected: {one}; {two}",
    ), f"a 35-character token gave {short!r}"
    long = _refusal(lambda: put("long", "L" * 129))
    one, two = sorted([_LENGTH_MAX, _PATTERN], key=long[1].find)
    assert long == (
        "InvalidParameterException",
        f"2 validation errors detected: {one}; {two}",
    ), f"a 129-character token gave {long!r}"

    low = put("min", "m" * 36)["queryDefinitionId"]
    ctx.on_cleanup(lambda i=low: _forget(logs, i))
    high = put("max", "M" * 128)["queryDefinitionId"]
    ctx.on_cleanup(lambda i=high: _forget(logs, i))
    assert low != high, "two definitions saved with different tokens share one id"

    listed = _until_listed(logs, prefix, {low, high})
    assert listed == {low: f"{prefix}-min", high: f"{prefix}-max"}, (
        f"saved queries under the run's prefix were {sorted(listed.values())!r}; "
        "expected only the 36- and 128-character token saves"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
