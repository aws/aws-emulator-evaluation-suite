"""list-guardrail-versions-pages-one-version-per-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-guardrail-versions-pages-one-version-per-token"
GROUP = "pagination"
SERVICES = ["bedrock"]


def _teardown(undo, *not_found):
    """A cleanup that returns only on the guardrail's own not-found code and raises otherwise."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_ready(bedrock, guardrail_id, version, ctx):
    """Poll GetGuardrail for one version until it leaves its transitional status."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, (180.0 if left is None else left) - 60.0)
    while True:
        seen = bedrock.get_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion=version)
        if seen["status"] in ("READY", "FAILED"):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail version {version!r} stayed {seen['status']!r}")
        time.sleep(2)


def _walk(bedrock, guardrail_id, page_size):
    """Every page of one guardrail's version listing at ``page_size``, in request order."""
    pages = []
    token = None
    while True:
        kwargs = {"guardrailIdentifier": guardrail_id, "maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        page = bedrock.list_guardrails(**kwargs)
        pages.append(page)
        token = page.get("nextToken")
        if not token:
            return pages
        if len(pages) > 10:
            raise AssertionError(f"listing of three versions still had a nextToken after {len(pages)} pages")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListGuardrails for one guardrail at maxResults=1 returns one version per page and a nextToken
    until the draft and both published versions are listed, each exactly once.
    """
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-grpage-")
    created = bedrock.create_guardrail(
        name=name,
        description="sim2real version paging",
        blockedInputMessaging="Input withheld by policy.",
        blockedOutputsMessaging="Output withheld by policy.",
        wordPolicyConfig={"wordsConfig": [{"text": "pagingword"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    guardrail_id = created["guardrailId"]
    ctx.on_cleanup(_teardown(
        lambda: bedrock.delete_guardrail(guardrailIdentifier=guardrail_id), "ResourceNotFoundException"
    ))
    _until_ready(bedrock, guardrail_id, "DRAFT", ctx)

    published = []
    for note in ("first snapshot", "second snapshot"):
        made = bedrock.create_guardrail_version(guardrailIdentifier=guardrail_id, description=note)
        published.append(made["version"])
        _until_ready(bedrock, guardrail_id, made["version"], ctx)
    assert published == ["1", "2"], f"published versions were numbered {published!r}, expected ['1', '2']"

    whole = _walk(bedrock, guardrail_id, 100)
    assert len(whole) == 1, f"an unpaged listing of three versions took {len(whole)} pages"
    listed = sorted(g["version"] for g in whole[0]["guardrails"])
    assert listed == ["1", "2", "DRAFT"], f"the unpaged version listing holds {listed!r}"

    pages = _walk(bedrock, guardrail_id, 1)
    sizes = [len(p["guardrails"]) for p in pages]
    assert sizes == [1, 1, 1], f"maxResults=1 over three versions gave page sizes {sizes!r}"
    with_token = [bool(p.get("nextToken")) for p in pages]
    assert with_token == [True, True, False], f"nextToken presence per page was {with_token!r}"
    paged = [p["guardrails"][0] for p in pages]
    versions = sorted(g["version"] for g in paged)
    assert versions == ["1", "2", "DRAFT"], f"the paged walk returned versions {versions!r}"
    others = sorted({g["id"] for g in paged} - {guardrail_id})
    assert not others, f"the paged walk of one guardrail returned {len(others)} other guardrail id(s)"
    names = {g["name"] for g in paged}
    assert names == {name}, f"the paged walk returned names {sorted(names)!r}, expected only {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
