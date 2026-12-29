"""workload-identity-template-untag-restores-prior-tag-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workload-identity-template-untag-restores-prior-tag-set"
GROUP = "tagging"
SERVICES = ["iam"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_provider(iam, arn: str) -> None:
    """Delete the provider and follow its deletion task until it reports SUCCEEDED."""
    try:
        task = iam.delete_workload_identity_provider(WorkloadIdentityProviderArn=arn)["DeletionTaskId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    deadline = time.monotonic() + 120.0
    while True:
        status = iam.get_workload_identity_provider_deletion_status(DeletionTaskId=task)["Status"]
        if status == "SUCCEEDED":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"provider deletion task ended at {status!r}")
        time.sleep(2)


def _tag_map(iam, arn: str) -> dict[str, str]:
    """Every tag on the template, across all ListWorkloadIdentityTemplateTags pages."""
    found: dict[str, str] = {}
    marker = None
    while True:
        kwargs = {"WorkloadIdentityTemplateArn": arn}
        if marker:
            kwargs["Marker"] = marker
        page = iam.list_workload_identity_template_tags(**kwargs)
        for tag in page["Tags"]:
            assert tag["Key"] not in found, f"tag key {tag['Key']!r} listed twice"
            found[tag["Key"]] = tag["Value"]
        if not page.get("IsTruncated"):
            return found
        marker = page["Marker"]


def _settle(ctx, read, want, what: str):
    """Poll ``read()`` until it equals ``want``: tag writes may reach readers late."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        try:
            got = read()
        except ClientError as exc:
            # A new template may answer NoSuchEntity until it is visible.
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
            got = None
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Untagging the keys a TagWorkloadIdentityTemplate call just added restores the tag set
    listed before it, and untagging a key whose value a tag call replaced removes the key
    rather than bringing back its earlier value; GetWorkloadIdentityTemplate agrees each time.
    """
    iam = ctx.client("iam")
    provider = ctx.unique_name("sim2real-witu-p-")
    template = ctx.unique_name("sim2real-witu-t-")

    provider_arn = iam.create_workload_identity_provider(
        ProviderName=provider, Scheme="NONE", ResourceScope="ACCOUNT",
        Description="sim2real issuer for tag restore",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Arn"]
    ctx.on_cleanup(lambda a=provider_arn: _remove_provider(iam, a))
    want_provider = f"arn:aws:iam::{ctx.account}:workload-identity-provider/{provider}"
    assert provider_arn == want_provider, f"provider ARN {provider_arn!r}, expected {want_provider!r}"

    original = {"sim2real": CHECK, "owner": "ledger"}
    template_arn = iam.create_workload_identity_template(
        Name=template, ResourceScope="ACCOUNT", WorkloadIdentityProviderArn=provider_arn,
        PathPattern="{aws:RequestedRegion}/ledger/reader",
        Tags=[{"Key": k, "Value": v} for k, v in original.items()],
    )["Arn"]
    ctx.on_cleanup(_teardown(
        lambda a=template_arn: iam.delete_workload_identity_template(WorkloadIdentityTemplateArn=a),
        "NoSuchEntity",
    ))
    want_template = f"arn:aws:iam::{ctx.account}:workload-identity-template/{template}"
    assert template_arn == want_template, f"template ARN {template_arn!r}, expected {want_template!r}"

    def get_tags() -> dict[str, str]:
        got = iam.get_workload_identity_template(WorkloadIdentityTemplateArn=template_arn)
        return {t["Key"]: t["Value"] for t in got.get("Tags", [])}

    before = _settle(ctx, lambda: _tag_map(iam, template_arn), original, "tags after create")
    _settle(ctx, get_tags, original, "GetWorkloadIdentityTemplate tags after create")

    added = {"shift": "night", "region-group": "west"}
    iam.tag_workload_identity_template(
        WorkloadIdentityTemplateArn=template_arn,
        Tags=[{"Key": k, "Value": v} for k, v in added.items()],
    )
    _settle(ctx, lambda: _tag_map(iam, template_arn), {**before, **added}, "tags after adding two")
    _settle(ctx, get_tags, {**before, **added}, "GetWorkloadIdentityTemplate tags after adding two")

    iam.untag_workload_identity_template(WorkloadIdentityTemplateArn=template_arn, TagKeys=list(added))
    restored = _settle(ctx, lambda: _tag_map(iam, template_arn), before, "tags after untagging the two")
    assert restored == original, f"untag left {restored!r}, expected the set from create {original!r}"
    _settle(ctx, get_tags, before, "GetWorkloadIdentityTemplate tags after untagging the two")

    iam.tag_workload_identity_template(
        WorkloadIdentityTemplateArn=template_arn, Tags=[{"Key": "owner", "Value": "payroll"}],
    )
    _settle(ctx, lambda: _tag_map(iam, template_arn), {**before, "owner": "payroll"},
            "tags after replacing the owner value")
    _settle(ctx, get_tags, {**before, "owner": "payroll"},
            "GetWorkloadIdentityTemplate tags after replacing the owner value")

    iam.untag_workload_identity_template(WorkloadIdentityTemplateArn=template_arn, TagKeys=["owner"])
    without_owner = {k: v for k, v in before.items() if k != "owner"}
    final = _settle(ctx, lambda: _tag_map(iam, template_arn), without_owner,
                    "tags after untagging the replaced key")
    assert "owner" not in final, f"untagging owner brought back a value: {final!r}"
    _settle(ctx, get_tags, without_owner, "GetWorkloadIdentityTemplate tags after untagging owner")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
