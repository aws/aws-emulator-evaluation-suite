"""deleting-a-middle-package-group-hands-its-child-and-packages-to-the-grandparent."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-a-middle-package-group-hands-its-child-and-packages-to-the-grandparent"
GROUP = "package-groups"
SERVICES = ["codeartifact"]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and treats only the named not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _children(ca, domain, pattern):
    pages = ca.get_paginator("list_sub_package_groups").paginate(
        domain=domain, packageGroup=pattern)
    return sorted(g["pattern"] for page in pages for g in page["packageGroups"])


def _all_groups(ca, domain):
    pages = ca.get_paginator("list_package_groups").paginate(domain=domain)
    return sorted(g["pattern"] for page in pages for g in page["packageGroups"])


def _members(ca, domain, pattern):
    pages = ca.get_paginator("list_associated_packages").paginate(
        domain=domain, packageGroup=pattern)
    return sorted((p["namespace"], p["package"]) for page in pages for p in page["packages"])


def _owner(ca, domain, namespace, package):
    return ca.get_associated_package_group(
        domain=domain, format="generic", namespace=namespace, package=package
    )["packageGroup"]["pattern"]


def _await(read, want, what, budget_s):
    """Poll ``read()`` until it equals ``want``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value == want:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never read {want!r} within {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _budget(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Deleting a middle package group makes its child a sub-group of the grandparent and moves its
    packages to the grandparent, while the published versions themselves stay in the repository.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-pgmid-").lower()
    repo = ctx.unique_name("sim2real-pgmid-repo-")
    namespace = ctx.unique_name("team").lower()
    pinned, loose = "build-tools", "docs-bundle"
    outer = "/generic/*"
    middle = f"/generic/{namespace}/*"
    leaf = f"/generic/{namespace}/{pinned}$"
    tag = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    ca.create_repository(domain=domain, repository=repo, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ca.delete_repository(domain=domain, repository=repo),
                             "ResourceNotFoundException"))
    for pattern in (outer, middle, leaf):
        ca.create_package_group(domain=domain, packageGroup=pattern, tags=tag)
        ctx.on_cleanup(_teardown(
            lambda p=pattern: ca.delete_package_group(domain=domain, packageGroup=p),
            "ResourceNotFoundException"))

    for package in (pinned, loose):
        body = f"{package} contents\n".encode()
        out = ca.publish_package_version(
            domain=domain, repository=repo, format="generic", namespace=namespace,
            package=package, packageVersion="2.1.0", assetContent=body, assetName="data.txt",
            assetSHA256=hashlib.sha256(body).hexdigest())
        assert (out["package"], out["status"]) == (package, "Published"), (
            f"publishing {package!r} answered {out['package']!r} / {out['status']!r}"
        )

    budget = _budget(ctx, 90)
    _await(lambda: _owner(ca, domain, namespace, loose), middle, f"{loose!r} owner", budget)
    _await(lambda: _children(ca, domain, outer), [middle], "the outer group's children", budget)
    _await(lambda: _members(ca, domain, middle), [(namespace, loose)],
           "the middle group's packages", budget)

    removed = ca.delete_package_group(domain=domain, packageGroup=middle)["packageGroup"]
    assert removed["pattern"] == middle, f"DeletePackageGroup returned {removed['pattern']!r}"

    groups = _all_groups(ca, domain)
    assert groups == sorted(["/*", outer, leaf]), f"after the delete the domain lists {groups!r}"
    parent = _await(
        lambda: ca.describe_package_group(domain=domain, packageGroup=leaf)
        ["packageGroup"]["parent"]["pattern"], outer, "the leaf group's parent", budget)
    assert parent == outer, f"the leaf group's parent is {parent!r}"
    _await(lambda: _children(ca, domain, outer), [leaf], "the outer group's children", budget)

    moved = _await(lambda: _owner(ca, domain, namespace, loose), outer,
                   f"{loose!r} owner after the delete", budget)
    assert moved == outer, f"{loose!r} associates with {moved!r}"
    kept = _owner(ca, domain, namespace, pinned)
    assert kept == leaf, f"{pinned!r}, matched exactly by the leaf, moved to {kept!r}"
    _await(lambda: _members(ca, domain, outer), [(namespace, loose)],
           "the outer group's packages", budget)

    versions = {
        package: [v["version"] for v in ca.list_package_versions(
            domain=domain, repository=repo, format="generic", namespace=namespace,
            package=package)["versions"]]
        for package in (pinned, loose)
    }
    assert versions == {pinned: ["2.1.0"], loose: ["2.1.0"]}, (
        f"after the group's delete the repository holds {versions!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
