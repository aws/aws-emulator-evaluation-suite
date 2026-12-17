"""code-interpreter-write-files-body-over-hundred-million-bytes-rejected."""
from __future__ import annotations

import hashlib
import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-interpreter-write-files-body-over-hundred-million-bytes-rejected"
GROUP = "file-tools"
SERVICES = ["bedrock-agentcore"]

_TOOL = "aws.codeinterpreter.v1"
_TEN_MIB = 10 * 1024 * 1024
_BODY_LIMIT = 100_000_000
_SESSION_ID = re.compile(r"^[0-9a-zA-Z]{1,40}$")
_HOOK = "before-send.bedrock-agentcore.InvokeCodeInterpreter"


def _lines(token: str, size: int) -> str:
    """ASCII text of exactly ``size`` bytes in numbered lines that carry the run token."""
    parts, total, n = [], 0, 0
    while total < size:
        line = f"{n:08d} {token} abcdefghijklmnopqrstuvwxyz0123456789\n"
        parts.append(line)
        total += len(line)
        n += 1
    return "".join(parts)[:size]


def _flat(token: str, size: int) -> str:
    """ASCII text of exactly ``size`` bytes with no character JSON escapes, so each is one byte."""
    unit = f"{token}-0123456789abcdefghijklmnopqrstuvwxyz-"
    return (unit * (size // len(unit) + 1))[:size]


def _write_args(path: str, text: str) -> dict:
    return {"content": [{"path": path, "text": text}]}


def _text_for_body(path: str, body_bytes: int) -> int:
    """The text length that makes the writeFiles request body exactly ``body_bytes`` long."""
    envelope = json.dumps({"name": "writeFiles", "arguments": _write_args(path, "")})
    return body_bytes - len(envelope.encode())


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
            res = block.get("resource") or {}
            if res.get("text") is not None:
                pieces.append(res["text"])
        if result.get("structuredContent"):
            structured = result["structuredContent"]
    return failed, "".join(pieces), structured


def _stat(client, session_id, path: str) -> str:
    """The interpreter's own view of ``path``: existence, size and SHA-256 on one line."""
    code = (
        "import hashlib, os\n"
        f"p = {path!r}\n"
        "if os.path.exists(p):\n"
        "    d = open(p, 'rb').read()\n"
        "    print('present', os.path.getsize(p), len(d), hashlib.sha256(d).hexdigest())\n"
        "else:\n"
        "    print('absent')"
    )
    failed, text, structured = _call(client, session_id, "executeCode",
                                     {"language": "python", "code": code})
    assert not failed, f"executeCode failed while reading {path!r}: {text[:500]!r}"
    assert structured is not None, f"executeCode returned no structuredContent: {text[:500]!r}"
    assert structured.get("exitCode") == 0, f"executeCode on {path!r} gave {structured!r}"
    return structured.get("stdout", "").strip()


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """writeFiles stores a 10 MiB text file byte for byte and a request body of exactly 100000000
    bytes, and refuses a body of 100000001 bytes with HTTP 413, writing nothing.
    """
    client = ctx.client("bedrock-agentcore")
    started = client.start_code_interpreter_session(
        codeInterpreterIdentifier=_TOOL, name=ctx.unique_name("ci-size-")
    )
    session_id = started["sessionId"]
    assert _SESSION_ID.match(session_id), f"sessionId {session_id!r} is not 1-40 alphanumerics"
    ctx.on_cleanup(lambda sid=session_id: client.stop_code_interpreter_session(
        codeInterpreterIdentifier=_TOOL, sessionId=sid))

    sent: list[int] = []

    def _measure(request, **_):
        sent.append(len(request.body or b""))

    client.meta.events.register(_HOOK, _measure)
    ctx.on_cleanup(lambda: client.meta.events.unregister(_HOOK, _measure))
    token = ctx.unique_name("t")

    # A 10 MiB text file round-trips through readFiles and the interpreter unchanged.
    small_path = "ten-mib.txt"
    small = _lines(token, _TEN_MIB)
    failed, text, _ = _call(client, session_id, "writeFiles", _write_args(small_path, small))
    assert not failed, f"writeFiles refused the {_TEN_MIB}-byte file: {text[:500]!r}"
    failed, text, _ = _call(client, session_id, "readFiles", {"paths": [small_path]})
    assert not failed, f"readFiles failed on the file writeFiles accepted: {text[:500]!r}"
    assert len(text) == _TEN_MIB, f"readFiles returned {len(text)} characters, not {_TEN_MIB}"
    assert text == small, "readFiles returned content that differs from what writeFiles stored"
    small_sha = hashlib.sha256(small.encode()).hexdigest()
    seen = _stat(client, session_id, small_path)
    assert seen == f"present {_TEN_MIB} {_TEN_MIB} {small_sha}", (
        f"the interpreter saw {seen!r} for the 10 MiB file, expected size {_TEN_MIB}"
    )

    # At the limit: a request body of exactly 100000000 bytes is accepted and stored whole.
    at_path = "at-limit.txt"
    at_text = _flat(token, _text_for_body(at_path, _BODY_LIMIT))
    sent.clear()
    failed, text, _ = _call(client, session_id, "writeFiles", _write_args(at_path, at_text))
    assert sent and set(sent) == {_BODY_LIMIT}, (
        f"the at-limit request body was {sent!r} bytes, not {_BODY_LIMIT}"
    )
    assert not failed, f"writeFiles refused a {_BODY_LIMIT}-byte request body: {text[:500]!r}"
    at_sha = hashlib.sha256(at_text.encode()).hexdigest()
    seen = _stat(client, session_id, at_path)
    assert seen == f"present {len(at_text)} {len(at_text)} {at_sha}", (
        f"the interpreter saw {seen!r} for the at-limit file of {len(at_text)} bytes"
    )

    # Just past the limit: one more byte of body is refused before any tool runs.
    past_path = "past-limit.txt"
    past_text = _flat(token, _text_for_body(past_path, _BODY_LIMIT + 1))
    sent.clear()
    try:
        accepted = _call(client, session_id, "writeFiles", _write_args(past_path, past_text))
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"),
               exc.response["ResponseMetadata"]["HTTPStatusCode"])
    else:
        raise AssertionError(
            f"a {_BODY_LIMIT + 1}-byte writeFiles body was accepted: isError={accepted[0]!r}"
        )
    assert sent and set(sent) == {_BODY_LIMIT + 1}, (
        f"the just-past request body was {sent!r} bytes, not {_BODY_LIMIT + 1}"
    )
    assert got == ("413", "HTTP content length exceeded 100000000 bytes.", 413), (
        f"the {_BODY_LIMIT + 1}-byte body was refused as {got!r}"
    )

    seen = _stat(client, session_id, past_path)
    assert seen == "absent", f"the refused file exists in the sandbox: {seen!r}"
    seen = _stat(client, session_id, at_path)
    assert seen == f"present {len(at_text)} {len(at_text)} {at_sha}", (
        f"the at-limit file changed after the refused write: {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
