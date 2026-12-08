"""list-code-signing-configs-pages-hold-each-item-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-code-signing-configs-pages-hold-each-item-once"
GROUP = "code-signing"
SERVICES = ["lambda"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _signing_profile(ctx) -> str:
    """A Lambda signing profile of this check's own; its version ARN is the allowed publisher."""
    signer = ctx.client("signer")
    name = ctx.unique_name("sim2realcsc").replace("-", "")[:64]
    made = signer.put_signing_profile(
        profileName=name, platformId="AWSLambda-SHA384-ECDSA", tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: signer.cancel_signing_profile(profileName=name))
    return made["profileVersionArn"]


def _new_config(ctx, lam, profile_arn: str, description: str, mode: str) -> str:
    made = lam.create_code_signing_config(
        Description=description,
        AllowedPublishers={"SigningProfileVersionArns": [profile_arn]},
        CodeSigningPolicies={"UntrustedArtifactOnDeployment": mode},
        Tags={"sim2real": CHECK},
    )["CodeSigningConfig"]
    arn = made["CodeSigningConfigArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_code_signing_config(CodeSigningConfigArn=arn),
                             "ResourceNotFoundException"))
    return arn


def _walk(lam, **params) -> list:
    """Every page of ListCodeSigningConfigs, following NextMarker, as a list of item lists."""
    pages, marker = [], None
    for _ in range(80):
        kw = dict(params)
        if marker:
            kw["Marker"] = marker
        page = lam.list_code_signing_configs(**kw)
        pages.append(page["CodeSigningConfigs"])
        marker = page.get("NextMarker")
        if not marker:
            return pages
    raise AssertionError("ListCodeSigningConfigs did not end within 80 pages")


def _wait_for(ctx, probe, what: str, cap_s: float = 120.0):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` at the deadline."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    end = time.monotonic() + limit
    last = None
    while time.monotonic() < end:
        last = probe()
        if last:
            return last
        time.sleep(2)
    raise AssertionError(f"timed out waiting for {what}; last observation {last!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCodeSigningConfigs paged two at a time returns at most two items per page, and the
    pages together hold each created configuration exactly once, as the unpaged listing does.
    """
    lam = ctx.client("lambda")
    profile = _signing_profile(ctx)
    marker = ctx.unique_name("sim2real-cscpg-")
    own = {_new_config(ctx, lam, profile, f"{marker} item {i}", "Warn") for i in range(3)}
    assert len(own) == 3, f"three creates returned {len(own)} distinct ARNs"

    def own_in_unpaged():
        seen = [c["CodeSigningConfigArn"] for p in _walk(lam) for c in p]
        return seen if own <= set(seen) else None

    unpaged = _wait_for(ctx, own_in_unpaged, "the three configurations to be listed")
    unpaged_own = sorted(a for a in unpaged if a in own)
    assert unpaged_own == sorted(own), f"the unpaged list held own items {len(unpaged_own)} times"

    pages = _walk(lam, MaxItems=2)
    sizes = [len(p) for p in pages]
    assert max(sizes) <= 2, f"MaxItems=2 produced pages of sizes {sizes!r}"
    assert len(pages) >= 2, f"three or more items fit on {len(pages)} page(s) of two"
    paged_own = sorted(c["CodeSigningConfigArn"] for p in pages for c in p
                       if c["CodeSigningConfigArn"] in own)
    assert paged_own == unpaged_own, (
        f"paging returned {len(paged_own)} own entries ({len(set(paged_own))} distinct), "
        f"expected each of the {len(own)} once"
    )
    described = sorted(c["Description"] for p in pages for c in p
                       if c["CodeSigningConfigArn"] in own)
    assert described == [f"{marker} item {i}" for i in range(3)], (
        f"paged items carried descriptions {described!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
