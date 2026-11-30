"""list-log-groups-name-pattern-term-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-log-groups-name-pattern-term-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_TERM = 24


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises when the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _listed(logs, pattern: str) -> list[str]:
    """Every log group name ListLogGroups returns for ``pattern``, following nextToken."""
    names: list[str] = []
    kwargs = {"logGroupNamePattern": pattern, "limit": 1000}
    while True:
        page = logs.list_log_groups(**kwargs)
        names.extend(g["logGroupName"] for g in page["logGroups"])
        token = page.get("nextToken")
        if not token:
            return names
        kwargs["nextToken"] = token


def _listed_with(logs, pattern: str, name: str) -> list[str]:
    """Poll ListLogGroups for ``pattern`` until ``name`` is listed or 60 s pass."""
    deadline = time.monotonic() + 60
    while True:
        names = _listed(logs, pattern)
        if name in names or time.monotonic() > deadline:
            return names
        time.sleep(3)


def _clauses(message: str) -> tuple[str, list[str]]:
    """A multi-error validation message as its header and its clauses, which AWS lists unordered."""
    header, _, body = message.partition(": ")
    return header, sorted(body.split("; "))


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLogGroups bounds logGroupNamePattern by its terms: 3 characters, five anchored 24-character
    terms and one 130-character term are served and find the caller's group, while 2 characters
    and a five-term pattern holding a 25-character term are refused.
    """
    logs = ctx.client("logs")
    raw = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))

    group = (ctx.unique_name("sim2real-llgp-") + "-boundary-target-").ljust(140, "t")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda name=group: _drop_group(logs, name))

    token = group[len("sim2real-llgp-"):]
    shortest = token[:3]
    assert len(shortest) == 3, f"3-character term has length {len(shortest)}"
    found = _listed_with(logs, shortest, group)
    assert group in found, (
        f"a 3-character pattern {shortest!r} returned {len(found)} group(s) without the created one"
    )

    own_term = "^" + group[:_TERM]
    fillers = [f"^unmatched-term-{i}".ljust(_TERM + 1, "z") for i in range(4)]
    longest = "|".join([own_term, *fillers])
    assert len(longest) == 129, f"composed pattern has length {len(longest)}, expected 129"
    found = _listed_with(logs, longest, group)
    assert group in found, (
        f"a 129-character pattern of five anchored terms returned {len(found)} group(s) "
        f"without the created one"
    )

    service_pattern = (
        "(\\^?[\\.\\-_\\/#A-Za-z0-9]{3,512})|(\\^?[\\.\\-_\\/#A-Za-z0-9]{3,24})"
        "(\\|\\^?[\\.\\-_\\/#A-Za-z0-9]{3,24}){0,4}"
    )
    pattern_clause = (
        "Value at 'logGroupNamePattern' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {service_pattern}"
    )
    code, message = _refusal(lambda: raw.list_log_groups(logGroupNamePattern=shortest[:2]))
    want = (
        "InvalidParameterException",
        f"2 validation errors detected: {pattern_clause}; Value at 'logGroupNamePattern' failed "
        "to satisfy constraint: Member must have length greater than or equal to 3",
    )
    assert (code, _clauses(message)) == (want[0], _clauses(want[1])), (
        f"a 2-character pattern gave {(code, message)!r}, expected {want!r} in any clause order"
    )

    single = "^" + group[:129]
    assert len(single) == 130, f"single-term pattern has length {len(single)}"
    found = _listed_with(logs, single, group)
    assert group in found, (
        f"a 130-character single-term pattern returned {len(found)} group(s) without the created one"
    )

    wide_term = longest + "z"
    got = _refusal(lambda: raw.list_log_groups(logGroupNamePattern=wide_term))
    want = ("InvalidParameterException", f"1 validation error detected: {pattern_clause}")
    assert got == want, f"five terms with a 25-character one gave {got!r}, expected {want!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
