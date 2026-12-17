"""list-package-version-assets-pages-one-asset-at-a-time-without-repeats."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-package-version-assets-pages-one-asset-at-a-time-without-repeats"
GROUP = "pagination"
SERVICES = ["codeartifact"]

_FILES = {
    "alpha.txt": b"first file of the version\n",
    "beta.bin": bytes(range(64)),
    "gamma.json": b'{"part": 3}\n',
}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListPackageVersionAssets with maxResults 1 returns at most one asset per page and its
    nextToken walk yields every asset of the version exactly once, each with the bytes' SHA-256.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/APIReference/API_ListPackageVersionAssets.html
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-pg-").lower()
    repository = ctx.unique_name("sim2real-pg-repo-")
    package = ctx.unique_name("pager-")
    coords = dict(domain=domain, repository=repository, format="generic",
                  namespace="sim2real", package=package, packageVersion="2.1.0")

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain),
                             "ResourceNotFoundException"))
    ca.create_repository(domain=domain, repository=repository,
                         tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ca.delete_repository(domain=domain, repository=repository),
        "ResourceNotFoundException"))

    names = list(_FILES)
    for i, name in enumerate(names):
        last = i == len(names) - 1
        extra = {} if last else {"unfinished": True}
        out = ca.publish_package_version(
            assetContent=_FILES[name], assetName=name,
            assetSHA256=hashlib.sha256(_FILES[name]).hexdigest(), **coords, **extra)
        want = "Published" if last else "Unfinished"
        assert out["status"] == want, (
            f"publishing asset {name!r} left the version {out['status']!r}, expected {want!r}"
        )

    list_args = {k: v for k, v in coords.items() if k != "packageVersion"}
    seen: list[str] = []
    hashes: dict[str, str] = {}
    pages = 0
    tokens = 0
    token = None
    while True:
        pages += 1
        assert pages <= len(_FILES) + 2, (
            f"the nextToken walk did not end after {pages - 1} pages of maxResults 1 over "
            f"{len(_FILES)} assets; seen so far {seen!r}"
        )
        extra = {"nextToken": token} if token else {}
        page = ca.list_package_version_assets(
            packageVersion=coords["packageVersion"], maxResults=1, **list_args, **extra)
        batch = page["assets"]
        assert len(batch) <= 1, (
            f"a page requested with maxResults 1 returned {len(batch)} assets: "
            f"{[a['name'] for a in batch]!r}"
        )
        for asset in batch:
            seen.append(asset["name"])
            hashes[asset["name"]] = asset["hashes"]["SHA-256"]
        token = page.get("nextToken")
        if not token:
            break
        tokens += 1

    assert sorted(seen) == sorted(names), (
        f"the paged walk returned assets {seen!r}; expected each of {sorted(names)!r} exactly once"
    )
    assert tokens >= len(names) - 1, (
        f"only {tokens} page(s) carried a nextToken while {len(names)} assets were listed one per "
        f"page"
    )
    wrong = {n: h for n, h in hashes.items() if h != hashlib.sha256(_FILES[n]).hexdigest()}
    assert not wrong, f"listed SHA-256 values do not match the published bytes: {wrong!r}"

    whole = ca.list_package_version_assets(
        packageVersion=coords["packageVersion"], **list_args)
    assert sorted(a["name"] for a in whole["assets"]) == sorted(names), (
        f"an unpaged listing returned {[a['name'] for a in whole['assets']]!r}, expected "
        f"{sorted(names)!r}"
    )
    assert not whole.get("nextToken"), (
        f"an unpaged listing of {len(names)} assets still returned a nextToken"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
