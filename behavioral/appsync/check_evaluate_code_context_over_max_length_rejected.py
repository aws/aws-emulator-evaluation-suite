"""evaluate-code-context-over-max-length-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "evaluate-code-context-over-max-length-rejected"
GROUP = "evaluate-code"
SERVICES = ["appsync"]

_CONTEXT_MAX = 28000
_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_CODE = (
    "export function request(ctx) {\n"
    "  const filler = ctx.arguments.filler;\n"
    "  return { length: filler.length, edge: filler.slice(-3) };\n"
    "}\n"
    "export function response(ctx) {\n"
    "  return ctx.result;\n"
    "}\n"
)


def _context_of(total: int) -> str:
    """A JSON context of exactly ``total`` characters whose filler string ends in 'end'."""
    shell = json.dumps({"arguments": {"filler": ""}}, separators=(",", ":"))
    filler = "f" * (total - len(shell) - 3) + "end"
    context = json.dumps({"arguments": {"filler": filler}}, separators=(",", ":"))
    assert len(context) == total, f"built a {len(context)}-character context, wanted {total}"
    return context


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        f"the evaluation was accepted: {str(result.get('evaluationResult'))[:200]!r}"
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """EvaluateCode runs a handler on a context of exactly 28000 characters and sees all of it,
    and refuses a context one character longer without evaluating it.
    """
    appsync = ctx.client("appsync")
    at_limit = _context_of(_CONTEXT_MAX)
    filler_len = len(json.loads(at_limit)["arguments"]["filler"])

    evaluated = appsync.evaluate_code(
        runtime=_RUNTIME, code=_CODE, context=at_limit, function="request"
    )
    assert "error" not in evaluated, f"the at-limit evaluation failed: {evaluated.get('error')!r}"
    result = json.loads(evaluated["evaluationResult"])
    assert result == {"length": filler_len, "edge": "end"}, (
        f"the handler saw {result!r}, expected the full {filler_len}-character filler"
    )

    code, message = _refusal(
        lambda: appsync.evaluate_code(
            runtime=_RUNTIME, code=_CODE, context=_context_of(_CONTEXT_MAX + 1), function="request"
        )
    )
    assert (code, message) == (
        "BadRequestException",
        "1 validation error detected: Value at 'context' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_CONTEXT_MAX}",
    ), (
        f"a {_CONTEXT_MAX + 1}-character context was refused with {code!r}: {message[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
