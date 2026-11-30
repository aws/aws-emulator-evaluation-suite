"""get-log-object-pointer-length-bound-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-log-object-pointer-length-bound-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_MAX_POINTER = 512


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises when the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A 512-character logObjectPointer passes the length bound and is judged on its format, while
    a 513-character or empty pointer is refused by the length constraint itself.
    """
    raw = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))

    at_limit = ctx.unique_name("sim2real-llo-").ljust(_MAX_POINTER, "q")
    assert len(at_limit) == _MAX_POINTER, f"pointer has length {len(at_limit)}"

    got = _refusal(lambda: raw.get_log_object(logObjectPointer=at_limit))
    want = ("InvalidParameterException", "Invalid log object pointer format.")
    assert got == want, f"a {_MAX_POINTER}-character pointer gave {got!r}, expected {want!r}"

    over = at_limit + "q"
    got = _refusal(lambda: raw.get_log_object(logObjectPointer=over))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over}' at 'logObjectPointer' failed to satisfy "
        "constraint: Member must have length less than or equal to 512",
    )
    assert got == want, f"a 513-character pointer gave {got!r}, expected {want!r}"

    got = _refusal(lambda: raw.get_log_object(logObjectPointer=""))
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value '' at 'logObjectPointer' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    )
    assert got == want, f"an empty pointer gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
