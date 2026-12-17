"""code-interpreter-list-files-scopes-to-directory-path."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "code-interpreter-list-files-scopes-to-directory-path"
GROUP = "code-interpreter-files"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed built-in Code Interpreter, addressable without creating one.
_BUILT_IN = "aws.codeinterpreter.v1"


def _tool(client, session_id: str, name: str, arguments: dict) -> dict:
    """Run one tool call and fold its event stream into entries, texts and the error flag."""
    stream = client.invoke_code_interpreter(
        codeInterpreterIdentifier=_BUILT_IN, sessionId=session_id, name=name, arguments=arguments
    )["stream"]
    folded = {"entries": {}, "uris": {}, "texts": [], "failed": False}
    for event in stream:
        result = event.get("result")
        if result is None:
            continue
        folded["failed"] = folded["failed"] or bool(result.get("isError"))
        for block in result.get("content", []):
            if block.get("type") == "resource_link":
                folded["entries"][block["name"]] = block.get("description")
                folded["uris"][block["name"]] = block.get("uri")
            elif block.get("type") == "text":
                folded["texts"].append(block["text"])
    return folded


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """listFiles lists exactly the direct children of its directoryPath argument, typed as File or
    Directory, reports a missing directory or a file path in band, and ignores a `path` argument.
    """
    client = ctx.client("bedrock-agentcore")
    session_id = client.start_code_interpreter_session(codeInterpreterIdentifier=_BUILT_IN)["sessionId"]
    ctx.on_cleanup(
        lambda sid=session_id: client.stop_code_interpreter_session(
            codeInterpreterIdentifier=_BUILT_IN, sessionId=sid
        )
    )

    root = ctx.unique_name("sim2real-tree-")
    wrote = _tool(client, session_id, "writeFiles", {"content": [
        {"path": f"{root}/top.txt", "text": "first level"},
        {"path": f"{root}/inner/deep.txt", "text": "second level"},
    ]})
    assert not wrote["failed"], f"writeFiles of the two-level tree failed: {wrote['texts']!r}"

    top = _tool(client, session_id, "listFiles", {"directoryPath": root})
    assert not top["failed"], f"listFiles of {root!r} failed: {top['texts']!r}"
    assert top["entries"] == {"inner": "Directory", "top.txt": "File"}, (
        f"listFiles of the tree root returned {top['entries']!r}; expected only its two direct children"
    )
    assert top["uris"] == {"inner": f"file:///{root}/inner", "top.txt": f"file:///{root}/top.txt"}, (
        f"listFiles entry URIs were {top['uris']!r}"
    )

    nested = _tool(client, session_id, "listFiles", {"directoryPath": f"{root}/inner"})
    assert not nested["failed"], f"listFiles of the nested directory failed: {nested['texts']!r}"
    assert nested["entries"] == {"deep.txt": "File"}, (
        f"listFiles of {root}/inner returned {nested['entries']!r}; expected only deep.txt"
    )

    missing = _tool(client, session_id, "listFiles", {"directoryPath": f"{root}/absent"})
    assert missing["failed"] and missing["entries"] == {}, (
        f"listFiles of a directory that does not exist did not fail in band: {missing!r}"
    )
    assert missing["texts"] == [f"Error executing tool list_files: Directory {root}/absent not found"], (
        f"listFiles of a missing directory reported {missing['texts']!r}"
    )

    on_file = _tool(client, session_id, "listFiles", {"directoryPath": f"{root}/top.txt"})
    assert on_file["failed"] and on_file["entries"] == {}, (
        f"listFiles of a regular file did not fail in band: {on_file!r}"
    )
    assert on_file["texts"] == [f"Error executing tool list_files: Path {root}/top.txt is not a directory"], (
        f"listFiles of a file path reported {on_file['texts']!r}"
    )

    # `path` is not the listFiles argument: the call lists the working directory instead.
    by_path = _tool(client, session_id, "listFiles", {"path": root})
    assert not by_path["failed"], f"listFiles with a path argument failed: {by_path['texts']!r}"
    assert by_path["entries"].get(root) == "Directory", (
        f"listFiles with only a path argument did not list the working directory holding {root!r}: "
        f"{sorted(by_path['entries'])!r}"
    )
    assert "top.txt" not in by_path["entries"], (
        f"listFiles honoured a path argument as the directory to list: {sorted(by_path['entries'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
