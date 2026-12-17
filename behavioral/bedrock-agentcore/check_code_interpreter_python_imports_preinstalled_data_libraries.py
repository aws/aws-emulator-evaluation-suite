"""code-interpreter-python-imports-preinstalled-data-libraries."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "code-interpreter-python-imports-preinstalled-data-libraries"
GROUP = "runtime"
SERVICES = ["bedrock-agentcore"]

_TOOL = "aws.codeinterpreter.v1"
_SESSION_ID = re.compile(r"^[0-9a-zA-Z]{1,40}$")
_VERSION = r"\d+\.\d+(?:\.\d+)?[0-9A-Za-z.+-]*"
_TWO_VERSIONS = re.compile(rf"^({_VERSION}) ({_VERSION})$")


def _call(client, session_id, name, arguments):
    """Collect one tool call's stream into its error flag, text and structured content."""
    resp = client.invoke_code_interpreter(
        codeInterpreterIdentifier=_TOOL, sessionId=session_id, name=name, arguments=arguments
    )
    pieces, failed, structured = [], False, None
    for event in resp["stream"]:
        result = event.get("result")
        if result is None:
            continue
        failed = failed or bool(result.get("isError"))
        for block in result.get("content") or []:
            if block.get("text") is not None:
                pieces.append(block["text"])
        if result.get("structuredContent"):
            structured = result["structuredContent"]
    return failed, "".join(pieces), structured


def _python(client, session_id, code: str):
    return _call(client, session_id, "executeCode", {"language": "python", "code": code})


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Python in the managed code interpreter imports pandas, numpy and matplotlib with no install
    step and prints their versions, which match the installed distribution metadata.
    """
    client = ctx.client("bedrock-agentcore")
    started = client.start_code_interpreter_session(
        codeInterpreterIdentifier=_TOOL, name=ctx.unique_name("ci-libs-")
    )
    session_id = started["sessionId"]
    assert _SESSION_ID.match(session_id), f"sessionId {session_id!r} is not 1-40 alphanumerics"
    ctx.on_cleanup(lambda sid=session_id: client.stop_code_interpreter_session(
        codeInterpreterIdentifier=_TOOL, sessionId=sid))

    failed, text, out = _python(
        client, session_id,
        "import pandas, numpy, matplotlib; print(pandas.__version__, numpy.__version__)",
    )
    assert not failed, f"importing pandas, numpy and matplotlib failed: {text[:800]!r}"
    assert out is not None, f"executeCode returned no structuredContent: {text[:800]!r}"
    assert out.get("exitCode") == 0, f"the import exited {out.get('exitCode')!r}: {out!r}"
    stdout = out.get("stdout", "").strip()
    match = _TWO_VERSIONS.match(stdout)
    assert match, f"stdout {stdout!r} is not two space-separated version strings"
    assert out.get("stderr", "").strip() == "", f"the import wrote to stderr: {out!r}"

    # The printed versions are those of the distributions already on disk, and matplotlib's
    # module version agrees with its own metadata: nothing was fetched for this call.
    failed, text, meta = _python(
        client, session_id,
        "from importlib.metadata import version\n"
        "import matplotlib\n"
        "print(version('pandas'), version('numpy'))\n"
        "print(matplotlib.__version__ == version('matplotlib'))",
    )
    assert not failed, f"reading the installed distribution metadata failed: {text[:800]!r}"
    assert meta is not None and meta.get("exitCode") == 0, f"metadata read gave {meta!r}"
    lines = meta.get("stdout", "").strip().splitlines()
    assert lines == [f"{match.group(1)} {match.group(2)}", "True"], (
        f"installed metadata reads {lines!r}, while the modules reported {stdout!r}"
    )

    # A module that is not installed is not supplied on import: the same interpreter refuses it.
    failed, text, missing = _python(client, session_id, "import no_such_module_q7x")
    assert missing is not None, f"executeCode returned no structuredContent: {text[:800]!r}"
    assert failed, f"importing an uninstalled module succeeded: {missing!r}"
    assert missing.get("exitCode") != 0, f"the failed import exited 0: {missing!r}"
    assert "ModuleNotFoundError: No module named 'no_such_module_q7x'" in (
        missing.get("stderr", "") + text
    ), f"the failed import did not report ModuleNotFoundError: {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
