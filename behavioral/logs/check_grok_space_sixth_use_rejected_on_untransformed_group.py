"""grok-space-sixth-use-rejected-on-untransformed-group."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-space-sixth-use-rejected-on-untransformed-group"
GROUP = "transformer-grok"
SERVICES = ["logs"]

# Literal letters fence each SPACE capture, so every run of whitespace lands in exactly one field.
LETTERS = "pqrstuv"


def _space_match(uses: int) -> str:
    parts = [LETTERS[0]]
    for i in range(uses):
        parts.append(f"%{{SPACE:gap{i}}}{LETTERS[i + 1]}")
    return "".join(parts)


def _error_of(call):
    """The (code, message) ``call`` is refused with; raises if it is accepted instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """SPACE is limited to five uses per grok match: a sixth is refused and leaves the log group
    without a transformer, while five uses are accepted and capture whitespace runs, empty included.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-space-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _remove_group(name=group) -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_remove_group)

    over = _space_match(6)
    refused = _error_of(lambda: logs.put_transformer(
        logGroupIdentifier=group, transformerConfig=[{"grok": {"match": over}}]))
    assert refused == ("InvalidParameterException",
                       "Pattern 'SPACE' is used more than the allowed limit of 5 times"), (
        f"a sixth SPACE use gave {refused!r}"
    )

    before = logs.get_transformer(logGroupIdentifier=group)
    assert not before.get("transformerConfig"), (
        f"the refused put left a transformer on the group: {before.get('transformerConfig')!r}"
    )

    allowed = _space_match(5)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=[{"grok": {"match": allowed}}])
    after = logs.get_transformer(logGroupIdentifier=group)
    assert after.get("transformerConfig") == [{"grok": {"match": allowed}}], (
        f"the five-use SPACE transformer read back as {after.get('transformerConfig')!r}"
    )

    gaps = ["  ", "\t", "", " ", "   "]
    line = LETTERS[0] + "".join(g + LETTERS[i + 1] for i, g in enumerate(gaps))
    out = logs.test_transformer(transformerConfig=after["transformerConfig"],
                                logEventMessages=[line])
    fields = json.loads(out["transformedLogs"][0]["transformedEventMessage"])
    expected = {f"gap{i}": g for i, g in enumerate(gaps)}
    assert fields == expected, f"SPACE captured {fields!r} from {line!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
