"""evaluate-code-non-json-context-reports-parse-error."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "evaluate-code-non-json-context-reports-parse-error"
GROUP = "evaluate"
SERVICES = ["appsync"]

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_CODE = (
    "export function request(ctx) { return {echoed: ctx.arguments.word}; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """EvaluateCode accepts any context text but runs the handler only on JSON: a context that
    is not JSON comes back as a parse error in the response, with no evaluation result."""
    appsync = ctx.client("appsync")

    good = appsync.evaluate_code(
        runtime=_RUNTIME,
        code=_CODE,
        context=json.dumps({"arguments": {"word": "kestrel"}}),
        function="request",
    )
    assert not good.get("error"), f"the JSON context evaluation reported an error: {good.get('error')!r}"
    result = json.loads(good["evaluationResult"])
    assert result == {"echoed": "kestrel"}, f"the handler returned {result!r}, expected the argument echoed"

    bad = appsync.evaluate_code(
        runtime=_RUNTIME, code=_CODE, context="arguments: kestrel", function="request"
    )
    assert "evaluationResult" not in bad, (
        f"a context that is not JSON still produced a result: {bad.get('evaluationResult')!r}"
    )
    assert "error" in bad, f"a context that is not JSON produced no error detail: {sorted(bad)!r}"
    headline = bad["error"]["message"].split("\n")[0]
    expected = (
        "Unrecognized token 'arguments': was expecting "
        "(JSON String, Number, Array, Object or token 'null', 'true' or 'false')"
    )
    assert headline == expected, f"parse error headline: expected {expected!r}, got {headline!r}"
    assert not bad["error"].get("codeErrors"), (
        f"the handler code is valid, yet code errors were reported: {bad['error']['codeErrors']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
