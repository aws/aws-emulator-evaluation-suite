"""put-transformer-add-keys-value-over-256-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-transformer-add-keys-value-over-256-chars-rejected"
GROUP = "transformers"
SERVICES = ["logs"]

_KEY = "region_label"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _chain(value: str) -> list:
    return [{"parseJSON": {}}, {"addKeys": {"entries": [{"key": _KEY, "value": value}]}}]


def _drop_group(logs, name: str) -> None:
    """Delete the group and wait until a prefix read no longer lists it."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for pause in (1, 2, 4, 8, 8):
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if not any(g["logGroupName"] == name for g in found):
            return
        time.sleep(pause)
    raise AssertionError(f"log group {name!r} was still listed after its delete")


def _drop_transformer(logs, name: str) -> None:
    try:
        logs.delete_transformer(logGroupIdentifier=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _stored_value(logs, name: str) -> str:
    """The addKeys value GetTransformer reports for the group's single entry."""
    chain = logs.get_transformer(logGroupIdentifier=name)["transformerConfig"]
    adds = [p["addKeys"]["entries"] for p in chain if "addKeys" in p]
    assert len(adds) == 1 and len(adds[0]) == 1, f"stored chain is not the one installed: {chain!r}"
    return adds[0][0]["value"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutTransformer stores an addKeys value of exactly 256 characters and applies it to events,
    but refuses 257 characters and keeps the stored transformer unchanged.
    """
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-ptf-addkeys-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=name: _drop_group(logs, n))

    at_limit = ("abcdefgh" * 32)
    over_limit = at_limit + "z"
    assert (len(at_limit), len(over_limit)) == (256, 257), "values were built with the wrong sizes"

    logs.put_transformer(logGroupIdentifier=name, transformerConfig=_chain(at_limit))
    ctx.on_cleanup(lambda n=name: _drop_transformer(logs, n))
    stored = _stored_value(logs, name)
    assert stored == at_limit, f"GetTransformer holds a {len(stored)}-char value, not the 256 sent"

    code, message = _refusal(
        lambda: logs.put_transformer(logGroupIdentifier=name, transformerConfig=_chain(over_limit))
    )
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'transformerConfig.2.member."
        "addKeys.entries.1.member.value' failed to satisfy constraint: Member must have length "
        "less than or equal to 256",
    ), f"a 257-char addKeys value was refused with {code!r}: {message!r}"

    kept = _stored_value(logs, name)
    assert kept == at_limit, f"after the refusal the stored value is {len(kept)} chars, not 256"

    # The stored chain really runs: the 256-char value lands on a parsed event.
    chain = logs.get_transformer(logGroupIdentifier=name)["transformerConfig"]
    out = logs.test_transformer(
        transformerConfig=chain, logEventMessages=[json.dumps({"status": "ok"})]
    )["transformedLogs"]
    assert len(out) == 1, f"TestTransformer returned {len(out)} events for one input: {out!r}"
    event = json.loads(out[0]["transformedEventMessage"])
    assert event == {"status": "ok", _KEY: at_limit}, f"the transformed event was {event!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
