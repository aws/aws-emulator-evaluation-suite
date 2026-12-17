"""converse-tool-config-declaring-one-name-twice-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-tool-config-declaring-one-name-twice-rejected"
GROUP = "request-validation"
SERVICES = ["bedrock-runtime"]

# Specific toolChoice is a per-model capability, so the model is pinned.
MODEL_ID = "amazon.nova-lite-v1:0"
_TOOL = "record_temperature"
_PROMPT = "Convert 212 degrees Fahrenheit to Celsius and record the result with the tool."
_SPEC = {
    "toolSpec": {
        "name": _TOOL,
        "description": "Record a temperature.",
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {"celsius": {"type": "integer"}},
                "required": ["celsius"],
            }
        },
    }
}


def _refusal(fn) -> tuple[str, str, int]:
    """The (code, message, HTTP status) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _converse(rt, tools: list[dict]):
    return rt.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": _PROMPT}]}],
        inferenceConfig={"maxTokens": 300, "temperature": 0.0},
        toolConfig={"tools": tools, "toolChoice": {"tool": {"name": _TOOL}}},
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
    """A toolConfig that declares the same tool name twice is refused, naming the duplicate's index,
    while the single declaration runs the forced tool and returns {"celsius": 100} for 212F.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ToolConfiguration.html
    """
    rt = ctx.client("bedrock-runtime")

    control = _converse(rt, [_SPEC])
    assert control["stopReason"] == "tool_use", (
        f"the single declaration must end the turn with 'tool_use'; got {control['stopReason']!r}"
    )
    uses = [b["toolUse"] for b in control["output"]["message"]["content"] if "toolUse" in b]
    assert [(u["name"], u["input"]) for u in uses] == [(_TOOL, {"celsius": 100})], (
        f"the control must call {_TOOL!r} with {{'celsius': 100}}; got {uses!r}"
    )

    got = _refusal(lambda: _converse(rt, [_SPEC, _SPEC]))
    expected = (
        "ValidationException",
        f"The tool {_TOOL} is already defined at toolConfig.tools.1.",
        400,
    )
    assert got == expected, (
        f"a second declaration of {_TOOL!r} must be refused as {expected!r}; got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
