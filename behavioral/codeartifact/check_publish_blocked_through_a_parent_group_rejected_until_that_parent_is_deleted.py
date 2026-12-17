"""publish-blocked-through-a-parent-group-rejected-until-that-parent-is-deleted."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-blocked-through-a-parent-group-rejected-until-that-parent-is-deleted"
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it returned {answer!r}")


def _publish(ca, domain, repo, namespace, package, version, body):
    return ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=namespace,
        package=package, packageVersion=version, assetContent=body,
        assetName="payload.txt", assetSHA256=hashlib.sha256(body).hexdigest(),
    )


def _publish_restriction(ca, domain, pattern):
    group = ca.describe_package_group(domain=domain, packageGroup=pattern)["packageGroup"]
    return group, group["originConfiguration"]["restrictions"]["PUBLISH"]


def _await(read, done, what, budget_s):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _budget(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A package group inheriting PUBLISH=BLOCK from its parent refuses a direct publish; once the
    parent is deleted the group re-parents to the root, inherits ALLOW, and the same publish lands.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-pubblk-").lower()
    repo = ctx.unique_name("sim2real-pubblk-repo-")
    namespace = ctx.unique_name("ns").lower()
    other_ns = ctx.unique_name("open").lower()
    package = "release-notes"
    parent = f"/generic/{namespace}/*"
    child = f"/generic/{namespace}/{package}$"
    tag = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    ca.create_repository(domain=domain, repository=repo, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ca.delete_repository(domain=domain, repository=repo),
                             "ResourceNotFoundException"))

    ca.create_package_group(domain=domain, packageGroup=parent, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ca.delete_package_group(domain=domain, packageGroup=parent),
                             "ResourceNotFoundException"))
    ca.update_package_group_origin_configuration(
        domain=domain, packageGroup=parent, restrictions={"PUBLISH": "BLOCK"})
    ca.create_package_group(domain=domain, packageGroup=child, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ca.delete_package_group(domain=domain, packageGroup=child),
                             "ResourceNotFoundException"))

    group, publish = _publish_restriction(ca, domain, child)
    assert group["parent"]["pattern"] == parent, (
        f"the child group's parent is {group.get('parent')!r}, expected {parent!r}"
    )
    assert (publish["mode"], publish["effectiveMode"], publish["inheritedFrom"]["pattern"]) == (
        "INHERIT", "BLOCK", parent), f"the child group's PUBLISH restriction is {publish!r}"

    associated = _await(
        lambda: ca.get_associated_package_group(
            domain=domain, format="generic", namespace=namespace, package=package
        )["packageGroup"]["pattern"],
        lambda p: p == child, f"{package!r} associating with {child!r}", _budget(ctx, 90))
    assert associated == child, f"the package associates with {associated!r}"

    # Positive control: the same repository takes a publish outside the blocked namespace.
    opened = _publish(ca, domain, repo, other_ns, package, "1.0.0", b"open namespace\n")
    assert (opened["version"], opened["status"]) == ("1.0.0", "Published"), (
        f"the control publish answered {opened['version']!r} / {opened['status']!r}"
    )

    body = b"blocked until the parent group goes\n"
    refused = _refusal(lambda: _publish(ca, domain, repo, namespace, package, "1.0.0", body))
    expected = ("ValidationException",
                "The associated package-group is configured to block new versions from being published.")
    assert refused == expected, f"the blocked publish answered {refused!r}, expected {expected!r}"
    absent = _refusal(lambda: ca.describe_package_version(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        packageVersion="1.0.0"))
    assert absent == ("ResourceNotFoundException",
                      f"The generic package '{package}' with namespace '{namespace}' does not "
                      f"exist in repository '{repo}'."), (
        f"after the refused publish, DescribePackageVersion answered {absent!r}"
    )

    ca.delete_package_group(domain=domain, packageGroup=parent)
    gone = _refusal(lambda: ca.describe_package_group(domain=domain, packageGroup=parent))
    assert gone == ("ResourceNotFoundException",
                    f"Package Group not found not found. Package Group '{parent}' in domain "
                    f"{domain} owned by account {ctx.account} does not exist"), (
        f"DescribePackageGroup on the deleted parent answered {gone!r}"
    )

    _, publish = _await(lambda: _publish_restriction(ca, domain, child),
                        lambda gp: gp[0]["parent"]["pattern"] == "/*",
                        f"{child!r} re-parenting to the root", _budget(ctx, 90))
    assert (publish["mode"], publish["effectiveMode"], publish["inheritedFrom"]["pattern"]) == (
        "INHERIT", "ALLOW", "/*"), f"after the parent's delete PUBLISH reads {publish!r}"

    # Origin controls follow a group's delete with some delay, so the publish is retried while
    # it still answers the block, at most ten times.
    landed = None
    for _attempt in range(10):
        try:
            landed = _publish(ca, domain, repo, namespace, package, "1.0.0", body)
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if seen != expected:
                raise
            time.sleep(2)
    assert landed is not None, "the publish was still blocked after the parent group was deleted"
    assert (landed["version"], landed["status"]) == ("1.0.0", "Published"), (
        f"the publish after the delete answered {landed['version']!r} / {landed['status']!r}"
    )
    asset = ca.get_package_version_asset(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        packageVersion="1.0.0", asset="payload.txt")
    stored = asset["asset"].read()
    assert stored == body, f"the stored asset reads {stored!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
