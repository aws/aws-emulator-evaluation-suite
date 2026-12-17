"""list-guardrails-by-arn-lists-every-version."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-guardrails-by-arn-lists-every-version"
GROUP = "versioning"
SERVICES = ["bedrock"]

_SETTLE_S = 180.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assert_guardrail_shape(ctx, gid: str, arn: str) -> None:
    """The id is lowercase alphanumeric and the ARN is a guardrail ARN in this Region ending in that id."""
    assert re.fullmatch(r"[a-z0-9]{1,64}", gid), f"a guardrail id of {len(gid)} chars is not lowercase alphanumeric"
    pattern = rf"arn:aws:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:guardrail/{re.escape(gid)}"
    assert re.fullmatch(pattern, arn), "a created guardrail's ARN is not arn:aws:bedrock:<region>:<12 digits>:guardrail/<id>"


def _await_ready(bedrock, gid: str) -> None:
    """Poll the DRAFT until READY; a version can only be cut from a settled guardrail."""
    deadline = time.monotonic() + _SETTLE_S
    status = None
    while time.monotonic() < deadline:
        status = bedrock.get_guardrail(guardrailIdentifier=gid)["status"]
        if status == "READY":
            return
        time.sleep(2)
    raise AssertionError(f"guardrail DRAFT stayed {status!r} for {_SETTLE_S}s")


def _listed(bedrock, **kw) -> list[dict]:
    """Every summary ListGuardrails returns for ``kw``, all pages followed."""
    out: list[dict] = []
    token = None
    while True:
        page = bedrock.list_guardrails(**kw, **({"nextToken": token} if token else {}))
        out.extend(page["guardrails"])
        token = page.get("nextToken")
        if not token:
            return out


def _versions_of(bedrock, arn: str) -> list[str]:
    return sorted(g["version"] for g in _listed(bedrock, guardrailIdentifier=arn))


def _poll_versions(bedrock, arn: str, want: list[str]) -> list[str]:
    deadline = time.monotonic() + _SETTLE_S
    got = _versions_of(bedrock, arn)
    while got != want and time.monotonic() < deadline:
        time.sleep(2)
        got = _versions_of(bedrock, arn)
    return got


def _make_guardrail(ctx, bedrock, label: str) -> tuple[str, str]:
    made = bedrock.create_guardrail(
        name=ctx.unique_name(f"sim2real-grver-{label}-"),
        blockedInputMessaging="This request cannot be answered.",
        blockedOutputsMessaging="This answer cannot be shown.",
        wordPolicyConfig={"wordsConfig": [{"text": f"forbidden{label}"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    gid = made["guardrailId"]
    ctx.on_cleanup(
        _teardown(lambda g=gid: bedrock.delete_guardrail(guardrailIdentifier=g), "ResourceNotFoundException")
    )
    _assert_guardrail_shape(ctx, gid, made["guardrailArn"])
    return gid, made["guardrailArn"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListGuardrails given a guardrail's ARN lists DRAFT plus every published version of that
    guardrail alone, an unfiltered listing shows it once as DRAFT, and a deleted version drops out.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListGuardrails.html
    """
    bedrock = ctx.client("bedrock")
    gid, arn = _make_guardrail(ctx, bedrock, "main")
    other_gid, other_arn = _make_guardrail(ctx, bedrock, "other")

    published = []
    for note in ("first cut", "second cut"):
        _await_ready(bedrock, gid)
        cut = bedrock.create_guardrail_version(guardrailIdentifier=gid, description=note)
        status = cut["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 202, f"CreateGuardrailVersion answered HTTP {status!r}, expected 202"
        assert cut["guardrailId"] == gid, "CreateGuardrailVersion named a different guardrail id"
        published.append(cut["version"])
    assert published == ["1", "2"], f"two successive versions were numbered {published!r}"
    _await_ready(bedrock, other_gid)
    other_cut = bedrock.create_guardrail_version(guardrailIdentifier=other_gid)
    assert other_cut["version"] == "1", f"the other guardrail's first version is {other_cut['version']!r}"

    got = _poll_versions(bedrock, arn, ["1", "2", "DRAFT"])
    assert got == ["1", "2", "DRAFT"], f"listing by ARN gave versions {got!r}, expected DRAFT, 1 and 2"
    by_arn = _listed(bedrock, guardrailIdentifier=arn)
    foreign = sorted({g["id"] for g in by_arn} - {gid})
    assert not foreign, f"listing by one guardrail's ARN also returned {len(foreign)} other guardrail id(s)"
    assert all(g["arn"] == arn for g in by_arn), "a summary listed by ARN carries a different ARN"
    notes = {g["version"]: g.get("description") for g in by_arn}
    assert (notes["1"], notes["2"]) == ("first cut", "second cut"), (
        f"version descriptions listed as {notes!r}"
    )
    other_versions = _versions_of(bedrock, other_arn)
    assert other_versions == ["1", "DRAFT"], f"the other guardrail lists versions {other_versions!r}"

    unfiltered = [g for g in _listed(bedrock) if g["id"] == gid]
    assert [g["version"] for g in unfiltered] == ["DRAFT"], (
        f"an unfiltered listing shows this guardrail as {[g['version'] for g in unfiltered]!r}, "
        "expected its DRAFT once"
    )

    bedrock.delete_guardrail(guardrailIdentifier=gid, guardrailVersion="1")
    after = _poll_versions(bedrock, arn, ["2", "DRAFT"])
    assert after == ["2", "DRAFT"], f"after deleting version 1 the ARN listing gave {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
