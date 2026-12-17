"""converse-tool-choice-naming-an-undeclared-tool-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-tool-choice-naming-an-undeclared-tool-rejected"
GROUP = "request-validation"
SERVICES = ["bedrock-runtime"]

# Specific toolChoice is a per-model capability, so the model is pinned.
MODEL_ID = "amazon.nova-lite-v1:0"
_DECLARED = "report_word"
_UNDECLARED = "report_number"
_WORDS = ["granite", "violin", "harbor", "mango", "pencil", "tundra"]
_PROMPT = (
    "Exactly one of these words names a fruit: "
    + ", ".join(_WORDS)
    + ". Report that word with the tool."
)


def _refusal(fn) -> tuple[str, str, int]:
    """The (code, message, HTTP status) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _converse(rt, choice: str):
    schema = {
        "type": "object",
        "properties": {"word": {"type": "string", "enum": _WORDS}},
        "required": ["word"],
    }
    return rt.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": _PROMPT}]}],
        inferenceConfig={"maxTokens": 300, "temperature": 0.0},
        toolConfig={
            "tools": [
                {
                    "toolSpec": {
                        "name": _DECLARED,
                        "description": "Report the chosen word.",
                        "inputSchema": {"json": schema},
                    }
                }
            ],
            "toolChoice": {"tool": {"name": choice}},
        },
    )


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A toolChoice naming a tool the request does not declare is refused with ValidationException, while
    the same request naming the declared tool runs it and returns the computed enum answer.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/tool-use.html
    """
    rt = ctx.client("bedrock-runtime")

    control = _converse(rt, _DECLARED)
    assert control["stopReason"] == "tool_use", (
        f"the declared forced tool must end the turn with 'tool_use'; got {control['stopReason']!r}"
    )
    uses = [b["toolUse"] for b in control["output"]["message"]["content"] if "toolUse" in b]
    assert [(u["name"], u["input"]) for u in uses] == [(_DECLARED, {"word": "mango"})], (
        f"the control must call {_DECLARED!r} with {{'word': 'mango'}}; got {uses!r}"
    )

    got = _refusal(lambda: _converse(rt, _UNDECLARED))
    expected = (
        "ValidationException",
        f"The tool {_UNDECLARED} at toolConfig.toolChoice.name is not defined in tools.",
        400,
    )
    assert got == expected, (
        f"a toolChoice naming an undeclared tool must be refused as {expected!r}; got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
