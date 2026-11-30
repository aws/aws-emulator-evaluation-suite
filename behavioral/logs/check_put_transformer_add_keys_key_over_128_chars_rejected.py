"""put-transformer-add-keys-key-over-128-chars-rejected."""

from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-transformer-add-keys-key-over-128-chars-rejected"
GROUP = "transformer-validation"
SERVICES = ["logs"]

KEY_MAX = 128
KEY_FIELD = (
    "1 validation error detected: Value at "
    "'transformerConfig.2.member.addKeys.entries.1.member.key'"
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _undo(fn, *gone: str):
    """A cleanup running ``fn``; only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _processors(key: str, value: str) -> list[dict]:
    return [
        {"parseJSON": {}},
        {"addKeys": {"entries": [{"key": key, "value": value, "overwriteIfExists": False}]}},
    ]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An addKeys entry key of 128 characters is stored and applied to events; keys of 129 and
    of 0 characters are refused and leave the stored transformer unchanged.
    """
    logs = ctx.client("logs")
    # The out-of-bounds keys go unvalidated by the SDK, and a server error is not re-sent.
    raw = ctx.client(
        "logs",
        config=Config(
            parameter_validation=False, retries={"total_max_attempts": 2, "mode": "standard"}
        ),
    )
    group = ctx.unique_name("sim2real-xfkey-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _undo(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    longest = "k" * KEY_MAX
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=_processors(longest, "on"))
    ctx.on_cleanup(
        _undo(
            lambda: logs.delete_transformer(logGroupIdentifier=group),
            "ResourceNotFoundException",
        )
    )

    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    keys = [e["key"] for p in stored if "addKeys" in p for e in p["addKeys"]["entries"]]
    assert keys == [longest], (
        f"stored addKeys keys have lengths {[len(k) for k in keys]!r}, want [128]"
    )

    sample = json.dumps({"level": "info"})
    tested = logs.test_transformer(
        transformerConfig=_processors(longest, "on"), logEventMessages=[sample]
    )["transformedLogs"]
    assert len(tested) == 1, f"TestTransformer returned {len(tested)} events for 1 input"
    out = json.loads(tested[0]["transformedEventMessage"])
    assert out == {"level": "info", longest: "on"}, (
        f"the transformed event carries keys of lengths {sorted(len(k) for k in out)!r} "
        f"and values {sorted(out.values())!r}, want the original field plus the 128-char key"
    )

    too_long = longest + "k"
    code, msg = _refusal(
        lambda: raw.put_transformer(
            logGroupIdentifier=group, transformerConfig=_processors(too_long, "off")
        )
    )
    expected = (
        f"{KEY_FIELD} failed to satisfy constraint: "
        "Member must have length less than or equal to 128"
    )
    assert (code, msg) == ("InvalidParameterException", expected), (
        f"a 129-character key gave {(code, msg)!r}, "
        f"want {('InvalidParameterException', expected)!r}"
    )

    code, msg = _refusal(
        lambda: raw.put_transformer(
            logGroupIdentifier=group, transformerConfig=_processors("", "off")
        )
    )
    expected = (
        f"{KEY_FIELD} failed to satisfy constraint: "
        "Member must have length greater than or equal to 1"
    )
    assert (code, msg) == ("InvalidParameterException", expected), (
        f"an empty key gave {(code, msg)!r}, want {('InvalidParameterException', expected)!r}"
    )

    after = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert after == stored, (
        f"a refused PutTransformer changed the stored transformer: {len(json.dumps(after))} "
        f"bytes of config now, {len(json.dumps(stored))} before"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
