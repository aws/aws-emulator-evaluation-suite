"""guardrail-version-by-arn-and-by-id-numbers-one-guardrail."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-version-by-arn-and-by-id-numbers-one-guardrail"
GROUP = "versioning"
SERVICES = ["bedrock"]

_SETTLED = frozenset({"READY", "FAILED"})


def _settled_status(bedrock, ident: str, version: str | None = None, budget_s: float = 180.0) -> str:
    """Poll GetGuardrail until the draft or ``version`` leaves its transitional status."""
    kwargs = {"guardrailIdentifier": ident}
    if version is not None:
        kwargs["guardrailVersion"] = version
    deadline = time.monotonic() + budget_s
    while True:
        status = bedrock.get_guardrail(**kwargs)["status"]
        if status in _SETTLED or time.monotonic() > deadline:
            return status
        time.sleep(2)


def _listed_versions(bedrock, guardrail_id: str) -> set[str]:
    """Numbered versions ListGuardrails reports for one guardrail, every page read."""
    versions: set[str] = set()
    kwargs = {"guardrailIdentifier": guardrail_id}
    while True:
        page = bedrock.list_guardrails(**kwargs)
        versions.update(g["version"] for g in page["guardrails"] if g["id"] == guardrail_id)
        token = page.get("nextToken")
        if not token:
            return versions - {"DRAFT"}
        kwargs["nextToken"] = token


def _until_versions(bedrock, guardrail_id: str, want: set[str], budget_s: float = 60.0) -> set[str]:
    deadline = time.monotonic() + budget_s
    while True:
        seen = _listed_versions(bedrock, guardrail_id)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


def _drop_guardrail(bedrock, guardrail_id: str) -> None:
    try:
        bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateGuardrailVersion takes the guardrail by its id or by its ARN: one call of each form
    numbers versions 1 and 2 of the same guardrail, each readable with its own description.
    """
    bedrock = ctx.client("bedrock")
    created = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-gr-ident-"),
        blockedInputMessaging="This request cannot be processed.",
        blockedOutputsMessaging="This answer cannot be shown.",
        wordPolicyConfig={"wordsConfig": [{"text": "pineapple pizza"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    guardrail_id, guardrail_arn = created["guardrailId"], created["guardrailArn"]
    ctx.on_cleanup(lambda gid=guardrail_id: _drop_guardrail(bedrock, gid))
    draft = _settled_status(bedrock, guardrail_id)
    assert draft == "READY", f"the new guardrail's draft settled as {draft!r}, expected 'READY'"

    by_id = bedrock.create_guardrail_version(
        guardrailIdentifier=guardrail_id, description="numbered through the id"
    )
    assert (by_id["guardrailId"], by_id["version"]) == (guardrail_id, "1"), (
        f"a version made through the id came back as version {by_id['version']!r} of "
        f"{'the same' if by_id['guardrailId'] == guardrail_id else 'another'} guardrail"
    )
    first = _settled_status(bedrock, guardrail_id, "1")
    assert first == "READY", f"version 1 settled as {first!r}, expected 'READY'"

    by_arn = bedrock.create_guardrail_version(
        guardrailIdentifier=guardrail_arn, description="numbered through the ARN"
    )
    assert (by_arn["guardrailId"], by_arn["version"]) == (guardrail_id, "2"), (
        f"a version made through the ARN came back as version {by_arn['version']!r} of "
        f"{'the same' if by_arn['guardrailId'] == guardrail_id else 'another'} guardrail"
    )
    second = _settled_status(bedrock, guardrail_arn, "2")
    assert second == "READY", f"version 2 settled as {second!r}, expected 'READY'"

    for version, wording in (("1", "numbered through the id"), ("2", "numbered through the ARN")):
        read = bedrock.get_guardrail(guardrailIdentifier=guardrail_arn, guardrailVersion=version)
        assert (read["guardrailId"], read["version"], read["description"]) == (
            guardrail_id,
            version,
            wording,
        ), (
            f"GetGuardrail of version {version} answered version {read['version']!r} with "
            f"description {read['description']!r}, expected {wording!r}"
        )

    listed = _until_versions(bedrock, guardrail_id, {"1", "2"})
    assert listed == {"1", "2"}, f"ListGuardrails shows versions {sorted(listed)!r}, expected ['1', '2']"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
