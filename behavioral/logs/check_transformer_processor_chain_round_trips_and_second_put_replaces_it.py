"""transformer-processor-chain-round-trips-and-second-put-replaces-it."""
from __future__ import annotations

import time
from itertools import zip_longest

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'transformer-processor-chain-round-trips-and-second-put-replaces-it'
GROUP = 'transformers'
SERVICES = ['logs']

_CHAIN = [
    {"parseJSON": {"source": "@message"}},
    {"copyValue": {"entries": [{"source": "user", "target": "actor", "overwriteIfExists": False}]}},
    {"renameKeys": {"entries": [{"key": "lvl", "renameTo": "level", "overwriteIfExists": True}]}},
    {"lowerCaseString": {"withKeys": ["level"]}},
    {"deleteKeys": {"withKeys": ["secret"]}},
]

_REPLACEMENT = [
    {"parseKeyValue": {"source": "@message", "fieldDelimiter": ";", "keyValueDelimiter": "="}},
    {"trimString": {"withKeys": ["note"]}},
]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_chain(logs, group: str, first_processor: str) -> dict:
    """Poll GetTransformer until its chain starts with ``first_processor``."""
    deadline = time.monotonic() + 60
    seen = None
    while time.monotonic() < deadline:
        seen = logs.get_transformer(logGroupIdentifier=group)
        chain = seen.get("transformerConfig") or [{}]
        if first_processor in chain[0]:
            return seen
        time.sleep(2)
    raise AssertionError(f"GetTransformer never led with {first_processor!r}; last read {seen!r}")


def _without_default_overwrite(sent: list, got: list) -> list:
    """``got`` minus an ``overwriteIfExists: false`` the sender omitted: the modelled default."""
    trimmed = []
    for want, read in zip_longest(sent, got):
        same_kind = isinstance(want, dict) and isinstance(read, dict) and read.keys() == want.keys()
        if same_kind and len(read) == 1:
            kind = next(iter(read))
            options = dict(read[kind])
            if "overwriteIfExists" not in want[kind] and options.get("overwriteIfExists") is False:
                del options["overwriteIfExists"]
            read = {kind: options}
        trimmed.append(read)
    return trimmed


def _processor_diff(want: list, got: list) -> list:
    """Each position where ``got`` differs from ``want``, with both values."""
    got = _without_default_overwrite(want, got)
    return [(i, w, g) for i, (w, g) in enumerate(zip_longest(want, got)) if w != g]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTransformer returns a log group's processor chain in order with every option as given,
    and a second PutTransformer replaces the whole chain rather than merging into it.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-xchain-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=_CHAIN)
    ctx.on_cleanup(_teardown(lambda: logs.delete_transformer(logGroupIdentifier=group),
                             "ResourceNotFoundException"))

    first = _await_chain(logs, group, "parseJSON")
    assert first.get("logGroupIdentifier") == group, (
        f"logGroupIdentifier read back as {first.get('logGroupIdentifier')!r}, expected the group name"
    )
    diff = _processor_diff(_CHAIN, first["transformerConfig"])
    assert diff == [], f"GetTransformer differs from the chain put, as (index, sent, read): {diff!r}"
    created = first.get("creationTime")
    assert isinstance(created, int) and created > 0, f"creationTime read back as {created!r}"

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=_REPLACEMENT)
    second = _await_chain(logs, group, "parseKeyValue")
    diff = _processor_diff(_REPLACEMENT, second["transformerConfig"])
    assert diff == [], f"the replacing chain reads back differently, as (index, sent, read): {diff!r}"
    assert second.get("creationTime") == created, (
        f"replacing the chain moved creationTime from {created!r} to {second.get('creationTime')!r}"
    )
    modified = second.get("lastModifiedTime")
    assert isinstance(modified, int) and modified >= created, (
        f"lastModifiedTime {modified!r} after a replace is not at or after creationTime {created!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
