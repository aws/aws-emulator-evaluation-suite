"""apply-guardrail-regex-anonymize-rewrites-each-match-to-its-name."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apply-guardrail-regex-anonymize-rewrites-each-match-to-its-name"
GROUP = "guardrail-masking"
SERVICES = ["bedrock-runtime"]

_ENTITY = "ticket_ref"
_PATTERN = "TKT-[0-9]{5}"


def _drop_guardrail(bedrock, guardrail_id: str):
    """Delete the guardrail; only its own not-found code counts as already gone."""

    def undo() -> None:
        try:
            bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _await_ready(bedrock, guardrail_id: str, budget_s: float = 120.0) -> None:
    """Poll the DRAFT until it reports READY; raise on FAILED or when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status = bedrock.get_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion="DRAFT")["status"]
        if status == "READY":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"guardrail never became READY; last status {status!r}")
        time.sleep(2)


def _regex_hits(answer) -> list:
    """Every (name, match, action) the sensitive-information policy reported for regexes."""
    hits = []
    for assessment in answer.get("assessments", []):
        for entry in assessment.get("sensitiveInformationPolicy", {}).get("regexes", []):
            hits.append((entry.get("name"), entry.get("match"), entry.get("action")))
    return hits


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A custom regex entity with ANONYMIZE rewrites every match in the text to {<entity name>},
    leaves the rest of the text as sent, and reports each match; text with no match passes.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-sensitive-filters.html
    """
    bedrock = ctx.client("bedrock")
    runtime = ctx.client("bedrock-runtime")

    created = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-gr-mask-"),
        description="sim2real custom regex entity masked in place",
        sensitiveInformationPolicyConfig={
            "regexesConfig": [{"name": _ENTITY, "pattern": _PATTERN, "action": "ANONYMIZE"}]
        },
        blockedInputMessaging="Prompt refused.",
        blockedOutputsMessaging="Reply refused.",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    guardrail_id = created["guardrailId"]
    ctx.on_cleanup(_drop_guardrail(bedrock, guardrail_id))
    _await_ready(bedrock, guardrail_id)

    refs = ["TKT-48213", "TKT-90377"]
    text = f"Refunds for {refs[0]} and {refs[1]} were approved; ticket TKT-12 stays open."
    expected = re.sub(_PATTERN, "{" + _ENTITY + "}", text)
    assert expected.count("{" + _ENTITY + "}") == 2, f"local derivation went wrong: {expected!r}"

    def apply(body: str):
        return runtime.apply_guardrail(
            guardrailIdentifier=guardrail_id,
            guardrailVersion="DRAFT",
            source="OUTPUT",
            content=[{"text": {"text": body}}],
        )

    masked = apply(text)
    assert masked["action"] == "GUARDRAIL_INTERVENED", (
        f"two regex matches did not intervene: action={masked['action']!r}"
    )
    assert [o["text"] for o in masked["outputs"]] == [expected], (
        f"masked outputs {masked['outputs']!r}, expected [{expected!r}]"
    )
    hits = sorted(_regex_hits(masked))
    assert hits == [(_ENTITY, ref, "ANONYMIZED") for ref in refs], f"regex assessment {hits!r}"

    plain_text = "Refunds for ticket TKT-12 were approved."
    plain = apply(plain_text)
    assert plain["action"] == "NONE", (
        f"text with no full match intervened: action={plain['action']!r} outputs={plain['outputs']!r}"
    )
    assert _regex_hits(plain) == [], f"text with no full match reported {_regex_hits(plain)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
