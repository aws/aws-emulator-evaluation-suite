"""converse-forced-tool-converts-212-fahrenheit-to-exactly-100-celsius."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "converse-forced-tool-converts-212-fahrenheit-to-exactly-100-celsius"
GROUP = "computed-output"
SERVICES = ["bedrock-runtime"]

# Specific toolChoice is a per-model capability, so the model is pinned.
MODEL_ID = "amazon.nova-lite-v1:0"
_TOOL = "record_temperature"
_FAHRENHEIT = 212
_PROMPT = (
    f"Convert {_FAHRENHEIT} degrees Fahrenheit to Celsius and record the result with the tool."
)


def _record_sent_bodies(client, operation: str) -> list[bytes]:
    """Collect the exact request body bytes each attempt of ``operation`` puts on the wire."""
    sent: list[bytes] = []

    def _keep(request, **_):
        body = request.body
        sent.append(body if isinstance(body, bytes) else (body or "").encode())

    client.meta.events.register(f"before-send.bedrock-runtime.{operation}", _keep)
    return sent


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A forced tool with an integer schema returns the structured object {"celsius": 100} for 212F,
    a value computed from the prompt and absent from the request bytes.

    Reference: https://docs.aws.amazon.com/nova/latest/userguide/prompting-tools-function.html
    """
    rt = ctx.client("bedrock-runtime")
    celsius = round((_FAHRENHEIT - 32) * 5 / 9)
    sent = _record_sent_bodies(rt, "Converse")
    schema = {
        "type": "object",
        "properties": {"celsius": {"type": "integer"}},
        "required": ["celsius"],
    }

    resp = rt.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": _PROMPT}]}],
        inferenceConfig={"maxTokens": 300, "temperature": 0.0},
        toolConfig={
            "tools": [
                {
                    "toolSpec": {
                        "name": _TOOL,
                        "description": "Record a temperature.",
                        "inputSchema": {"json": schema},
                    }
                }
            ],
            "toolChoice": {"tool": {"name": _TOOL}},
        },
    )

    assert sent, "no Converse request body was observed leaving the client"
    leaked = [b for b in sent if str(celsius).encode() in b]
    assert not leaked, (
        f"precondition: the answer {celsius} must not appear in the request bytes; it appeared "
        f"in {len(leaked)} of {len(sent)} sent bodies"
    )

    assert resp["stopReason"] == "tool_use", (
        f"a forced toolChoice must end the turn with stopReason 'tool_use'; "
        f"got {resp['stopReason']!r}"
    )
    uses = [b["toolUse"] for b in resp["output"]["message"]["content"] if "toolUse" in b]
    assert len(uses) == 1, f"expected exactly one toolUse block; got {len(uses)}: {uses!r}"
    assert uses[0]["name"] == _TOOL, (
        f"the forced tool {_TOOL!r} must be the one requested; got {uses[0]['name']!r}"
    )
    got = uses[0]["input"]
    assert got == {"celsius": celsius}, (
        f"the tool input must be exactly {{'celsius': {celsius}}}; got {got!r}"
    )
    assert type(got["celsius"]) is int, (
        f"an integer-typed schema member must arrive as a JSON integer; got "
        f"{type(got['celsius']).__name__} {got['celsius']!r}"
    )

    usage = resp["usage"]
    assert usage["totalTokens"] == usage["inputTokens"] + usage["outputTokens"], (
        f"usage.totalTokens must equal inputTokens + outputTokens; got {usage!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
