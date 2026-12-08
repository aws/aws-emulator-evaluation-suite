"""code-signing-config-listing-pages-one-at-a-time."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-signing-config-listing-pages-one-at-a-time"
GROUP = "pagination"
SERVICES = ["lambda"]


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


def _listed(lam) -> set[str]:
    """Every configuration ARN the listing returns at its default page size, all pages followed."""
    arns: set[str] = set()
    for page in lam.get_paginator("list_code_signing_configs").paginate():
        arns.update(c["CodeSigningConfigArn"] for c in page["CodeSigningConfigs"])
    return arns


def _walk(lam, deadline: float) -> list[dict]:
    """Every page of ListCodeSigningConfigs at MaxItems=1, each NextMarker passed back as Marker."""
    pages: list[dict] = []
    marker = None
    while True:
        kwargs = {"MaxItems": 1}
        if marker is not None:
            kwargs["Marker"] = marker
        resp = lam.list_code_signing_configs(**kwargs)
        pages.append(resp)
        marker = resp.get("NextMarker")
        if not marker:
            return pages
        assert time.monotonic() < deadline, (
            f"listing still issued a marker after {len(pages)} one-item pages"
        )


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging code signing configurations one item at a time returns each of the caller's own
    configurations exactly once, with a marker on every full page and none on the last.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ListCodeSigningConfigs.html
    """
    lam = ctx.client("lambda")
    signer = ctx.client("signer")

    profile = "sim2real_behav_cscpage_" + uuid.uuid4().hex[:12]
    version_arn = signer.put_signing_profile(
        profileName=profile, platformId="AWSLambda-SHA384-ECDSA",
        tags={"sim2real": CHECK},
    )["profileVersionArn"]
    ctx.on_cleanup(_teardown(lambda: signer.cancel_signing_profile(profileName=profile),
                             "ResourceNotFoundException"))
    assert version_arn.startswith(f"arn:aws:signer:{ctx.region}:{ctx.account}:/signing-profiles/"
                                  f"{profile}/"), f"profile version ARN has shape {version_arn!r}"

    label = ctx.unique_name("sim2real-behav-cscpage-")
    own: set[str] = set()
    for n in range(2):
        cfg = lam.create_code_signing_config(
            Description=f"{label}-{n}",
            AllowedPublishers={"SigningProfileVersionArns": [version_arn]},
            Tags={"sim2real": CHECK},
        )["CodeSigningConfig"]
        arn = cfg["CodeSigningConfigArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: lam.delete_code_signing_config(CodeSigningConfigArn=a),
            "ResourceNotFoundException"))
        assert arn == (f"arn:aws:lambda:{ctx.region}:{ctx.account}:code-signing-config:"
                       f"{cfg['CodeSigningConfigId']}"), f"created config ARN is {arn!r}"
        own.add(arn)

    # A listing read right after the creates may lag them; wait until both are listed.
    deadline = time.monotonic() + max(30.0, min(90.0, ctx.time_left() - 90.0))
    while not own <= _listed(lam) and time.monotonic() < deadline:
        time.sleep(2)

    pages = _walk(lam, time.monotonic() + max(30.0, ctx.time_left() - 30.0))
    seen = [c["CodeSigningConfigArn"] for p in pages for c in p["CodeSigningConfigs"]]

    assert len(pages) >= 2, f"two configurations fit in {len(pages)} one-item page(s)"
    first = pages[0]
    assert len(first["CodeSigningConfigs"]) == 1, (
        f"first page at MaxItems=1 held {len(first['CodeSigningConfigs'])} items"
    )
    assert first.get("NextMarker"), f"first full page carried no NextMarker: {first.get('NextMarker')!r}"
    oversized = [len(p["CodeSigningConfigs"]) for p in pages if len(p["CodeSigningConfigs"]) > 1]
    assert oversized == [], f"pages at MaxItems=1 held {oversized!r} items"
    short_with_marker = [i for i, p in enumerate(pages)
                         if p.get("NextMarker") and len(p["CodeSigningConfigs"]) != 1]
    assert short_with_marker == [], f"pages {short_with_marker!r} carried a marker but were not full"
    assert "NextMarker" not in pages[-1] or pages[-1]["NextMarker"] is None, (
        f"last page still carried NextMarker {pages[-1].get('NextMarker')!r}"
    )
    counts = {a: seen.count(a) for a in own}
    assert counts == {a: 1 for a in own}, (
        f"own configurations appeared {sorted(counts.values())!r} times across the pages, expected once each"
    )
    descriptions = sorted(c["Description"] for p in pages for c in p["CodeSigningConfigs"]
                          if c["CodeSigningConfigArn"] in own)
    assert descriptions == [f"{label}-0", f"{label}-1"], (
        f"own configurations listed with descriptions {descriptions!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
