"""describe-query-definitions-name-prefix-over-255-chars-rejected."""

from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-query-definitions-name-prefix-over-255-chars-rejected"
GROUP = "query-definition-validation"
SERVICES = ["logs"]

NAME_MAX = 255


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


def _ids_for_prefix(logs, prefix: str) -> list[str]:
    """Every query definition id DescribeQueryDefinitions returns for ``prefix``, all pages."""
    ids: list[str] = []
    kwargs = {"queryDefinitionNamePrefix": prefix, "maxResults": 1000}
    while True:
        page = logs.describe_query_definitions(**kwargs)
        ids += [d["queryDefinitionId"] for d in page.get("queryDefinitions", [])]
        token = page.get("nextToken")
        if not token:
            return ids
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A query definition prefix of the full 255-character name finds that definition; a
    256-character or empty prefix is refused instead of matching nothing.
    """
    logs = ctx.client("logs")
    raw = ctx.client("logs", config=Config(parameter_validation=False))

    stem = ctx.unique_name("sim2real-qdpfx-")
    name = stem + "q" * (NAME_MAX - len(stem))
    qd_id = logs.put_query_definition(
        name=name, queryString="fields @timestamp, @message | limit 5"
    )["queryDefinitionId"]
    ctx.on_cleanup(
        _undo(
            lambda: logs.delete_query_definition(queryDefinitionId=qd_id),
            "ResourceNotFoundException",
        )
    )

    # A list read just after the write may lag; poll until the definition shows up.
    for attempt in range(10):
        found = _ids_for_prefix(logs, name)
        if qd_id in found:
            break
        time.sleep(min(2**attempt, 8))
    assert found == [qd_id], (
        f"a prefix equal to the full 255-char name matched {len(found)} definition(s), "
        f"own included: {qd_id in found}; want exactly the one created"
    )
    by_stem = _ids_for_prefix(logs, stem)
    assert qd_id in by_stem, f"the shorter prefix did not match the definition among {len(by_stem)}"

    code, msg = _refusal(
        lambda: raw.describe_query_definitions(queryDefinitionNamePrefix=name + "q")
    )
    expected = (
        "1 validation error detected: Value at 'queryDefinitionNamePrefix' failed to satisfy "
        "constraint: Member must have length less than or equal to 255"
    )
    assert (code, msg) == ("InvalidParameterException", expected), (
        f"a 256-char prefix gave {(code, msg)!r}, want {('InvalidParameterException', expected)!r}"
    )

    code, msg = _refusal(lambda: raw.describe_query_definitions(queryDefinitionNamePrefix=""))
    expected = (
        "1 validation error detected: Value at 'queryDefinitionNamePrefix' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1"
    )
    assert (code, msg) == ("InvalidParameterException", expected), (
        f"an empty prefix gave {(code, msg)!r}, want {('InvalidParameterException', expected)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
