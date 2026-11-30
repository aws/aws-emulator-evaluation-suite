"""invoke-code-interpreter-runtime-not-matching-language-rejected."""
from __future__ import annotations

import random

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-code-interpreter-runtime-not-matching-language-rejected"
GROUP = "rejected-input"
SERVICES = ["bedrock-agentcore"]

_TOOL = "aws.codeinterpreter.v1"  # the AWS-managed built-in Code Interpreter


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """executeCode refuses python code on the deno runtime with a 400 before any stream opens, and
    the refused code never runs; the same code then runs on the python runtime, and javascript
    runs on the nodejs runtime.
    """
    ci = ctx.client("bedrock-agentcore")
    session_id = ci.start_code_interpreter_session(
        codeInterpreterIdentifier=_TOOL, name=ctx.unique_name("sim2real-ci-rt-"),
        sessionTimeoutSeconds=900,
    )["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: _stop(ci, sid))

    seed = random.randint(10_000, 99_999)
    kept, refused = f"kept_{seed}.txt", f"refused_{seed}.txt"

    out = _run_code(ci, session_id, "python", "python",
                    f"open({kept!r}, 'w').write('k')\nprint({seed} * 3)")
    assert out == f"{seed * 3}", f"python on the python runtime printed {out!r}, not {seed * 3}"

    refused_code = f"open({refused!r}, 'w').write('r')\nprint({seed} * 5)"
    got = _refusal(lambda: ci.invoke_code_interpreter(
        codeInterpreterIdentifier=_TOOL, sessionId=session_id, name="executeCode",
        arguments={"language": "python", "runtime": "deno", "code": refused_code}))
    assert got == (400, "ValidationException", "Runtime must be one of [python] for python language."), (
        f"python on the deno runtime was answered {got!r}"
    )

    probe = f"import os\nprint(os.path.exists({kept!r}), os.path.exists({refused!r}))"
    seen = _run_code(ci, session_id, "python", "python", probe)
    assert seen == "True False", (
        f"after the refusals the kept and refused files exist as {seen!r}, expected 'True False'"
    )

    out = _run_code(ci, session_id, "python", "python", refused_code)
    assert out == f"{seed * 5}", f"the refused code on the python runtime printed {out!r}"
    seen = _run_code(ci, session_id, "python", "python", probe)
    assert seen == "True True", f"after the accepted run the files exist as {seen!r}"

    out = _run_code(ci, session_id, "javascript", "nodejs", f"console.log({seed} + 7)")
    assert out == f"{seed + 7}", f"javascript on the nodejs runtime printed {out!r}"


def _stop(ci, session_id):
    try:
        ci.stop_code_interpreter_session(codeInterpreterIdentifier=_TOOL, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _run_code(ci, session_id, language, runtime, code):
    """The stdout text of one executeCode call that must succeed."""
    resp = ci.invoke_code_interpreter(
        codeInterpreterIdentifier=_TOOL, sessionId=session_id, name="executeCode",
        arguments={"language": language, "runtime": runtime, "code": code})
    results = [event["result"] for event in resp["stream"] if "result" in event]
    assert len(results) == 1, f"expected one result event, got {results!r}"
    assert not results[0].get("isError"), f"{language}/{runtime} failed: {results[0]!r}"
    return "".join(block.get("text", "") for block in results[0]["content"]).strip()


def _refusal(call):
    """(HTTP status, code, message) of a call refused before its stream opens.

    A refusal that arrives only as a stream event, or a call that succeeds, fails the check.
    """
    try:
        resp = call()
    except ClientError as exc:
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"]["Code"],
                exc.response["Error"]["Message"])
    try:
        events = list(resp["stream"])
    except ClientError as exc:
        raise AssertionError(f"refused only inside the stream: {exc.response['Error']!r}") from exc
    raise AssertionError(f"expected a refusal, but the stream answered {events!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
