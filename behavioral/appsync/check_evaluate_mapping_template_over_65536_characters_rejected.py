"""evaluate-mapping-template-over-65536-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "evaluate-mapping-template-over-65536-characters-rejected"
GROUP = "template-limits"
SERVICES = ["appsync"]

_LIMIT = 65536
_BODY = '{"echo": $util.toJson($ctx.arguments.marker)}'
_CONTEXT = '{"arguments": {"marker": "padded-template-evaluated"}}'


def _padded(total: int) -> str:
    """A VTL template of exactly ``total`` characters: a block comment, then a JSON body."""
    filler = total - len("#*") - len("*#") - len(_BODY)
    return "#*" + "p" * filler + "*#" + _BODY


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {str(result)[:200]!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A VTL template of exactly 65536 characters is evaluated in full, and one character more
    is refused with BadRequestException before any evaluation happens.
    """
    appsync = ctx.client("appsync")

    at_limit = _padded(_LIMIT)
    assert len(at_limit) == _LIMIT, f"built a {len(at_limit)}-character template, wanted {_LIMIT}"
    ok = appsync.evaluate_mapping_template(template=at_limit, context=_CONTEXT)
    assert "error" not in ok, f"the template at the limit reported an error: {ok.get('error')!r}"
    assert ok.get("evaluationResult") == '{"echo": "padded-template-evaluated"}', (
        f"the template at the limit evaluated to {ok.get('evaluationResult')!r}"
    )

    over = _padded(_LIMIT + 1)
    got = _refusal(lambda: appsync.evaluate_mapping_template(template=over, context=_CONTEXT))
    assert got == ("BadRequestException", (
        "1 validation error detected: Value at 'template' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}"
    )), (
        f"a {len(over)}-character template was refused with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
