"""workload-identity-template-tag-key-differing-only-in-case-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workload-identity-template-tag-key-differing-only-in-case-rejected"
GROUP = "tagging"
SERVICES = ["iam"]

_CASE_CLASH = (
    "The request was rejected because it would leave the resource with tag keys that differ only in case."
)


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn()`` draws; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _retire_provider(iam, arn: str) -> None:
    """Delete the provider, then wait for its deletion task to finish as SUCCEEDED."""
    try:
        task = iam.delete_workload_identity_provider(WorkloadIdentityProviderArn=arn)["DeletionTaskId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    deadline = time.monotonic() + 120.0
    status = None
    while time.monotonic() < deadline:
        status = iam.get_workload_identity_provider_deletion_status(DeletionTaskId=task)["Status"]
        if status == "SUCCEEDED":
            return
        if status == "FAILED":
            break
        time.sleep(2)
    raise AssertionError(f"provider deletion task stopped at {status!r}")


def _listed(iam, arn: str) -> dict[str, str]:
    """The template's tags as ``{key: value}``, read across every page."""
    out: dict[str, str] = {}
    kwargs = {"WorkloadIdentityTemplateArn": arn}
    while True:
        page = iam.list_workload_identity_template_tags(**kwargs)
        out.update({t["Key"]: t["Value"] for t in page["Tags"]})
        if not page.get("IsTruncated"):
            return out
        kwargs["Marker"] = page["Marker"]


def _holds(read, want, label: str) -> None:
    """Re-read for a bounded window and require ``want`` on every read: a refused write must
    not land late."""
    stop = time.monotonic() + 10.0
    while True:
        seen = read()
        assert seen == want, f"{label}: tags moved from {want!r} to {seen!r}"
        if time.monotonic() > stop:
            return
        time.sleep(2)


def _until(ctx, read, want, label: str) -> dict[str, str]:
    """Re-read until ``read()`` returns ``want``; a tag write may reach the list late."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    stop = time.monotonic() + cap
    while True:
        try:
            seen = read()
        except ClientError as exc:
            # A new template may answer NoSuchEntity until it is visible.
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
            seen = None
        if seen == want:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: wanted {want!r}, still reading {seen!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagWorkloadIdentityTemplate is refused with InvalidInput when a key would sit beside one
    differing only in case, attached or in the same request, and leaves the tags as they were;
    once the attached key is untagged, the same tag call succeeds.
    """
    iam = ctx.client("iam")
    provider = ctx.unique_name("sim2real-witc-p-")
    template = ctx.unique_name("sim2real-witc-t-")

    provider_arn = iam.create_workload_identity_provider(
        ProviderName=provider, Scheme="NONE", ResourceScope="ACCOUNT",
        Description="sim2real issuer for tag key case rules",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Arn"]
    ctx.on_cleanup(lambda a=provider_arn: _retire_provider(iam, a))
    want_provider = f"arn:aws:iam::{ctx.account}:workload-identity-provider/{provider}"
    assert provider_arn == want_provider, f"provider ARN {provider_arn!r}, expected {want_provider!r}"

    template_arn = iam.create_workload_identity_template(
        Name=template, ResourceScope="ACCOUNT", WorkloadIdentityProviderArn=provider_arn,
        PathPattern="{aws:RequestedRegion}/intake/{aws:SourceAccount}",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "cost", "Value": "shared"}],
    )["Arn"]
    ctx.on_cleanup(_teardown(
        lambda a=template_arn: iam.delete_workload_identity_template(WorkloadIdentityTemplateArn=a),
        "NoSuchEntity",
    ))
    want_template = f"arn:aws:iam::{ctx.account}:workload-identity-template/{template}"
    assert template_arn == want_template, f"template ARN {template_arn!r}, expected {want_template!r}"

    def read() -> dict[str, str]:
        return _listed(iam, template_arn)

    _until(ctx, read, {"sim2real": CHECK, "cost": "shared"}, "after create")

    # Positive control: a key no attached key resembles is accepted.
    iam.tag_workload_identity_template(
        WorkloadIdentityTemplateArn=template_arn, Tags=[{"Key": "lane", "Value": "a"}],
    )
    held = _until(ctx, read, {"sim2real": CHECK, "cost": "shared", "lane": "a"}, "after the control tag")

    clash = [{"Key": "Cost", "Value": "billed"}]
    got = _refusal(lambda: iam.tag_workload_identity_template(
        WorkloadIdentityTemplateArn=template_arn, Tags=clash,
    ))
    assert got == ("InvalidInput", _CASE_CLASH), f"Cost beside attached cost drew {got!r}"
    _holds(read, held, "after the refused Cost")

    pair = [{"Key": "zone", "Value": "1"}, {"Key": "Zone", "Value": "2"}]
    got = _refusal(lambda: iam.tag_workload_identity_template(
        WorkloadIdentityTemplateArn=template_arn, Tags=pair,
    ))
    assert got == ("InvalidInput", _CASE_CLASH), f"zone and Zone in one request drew {got!r}"
    _holds(read, held, "after the refused zone and Zone pair")

    iam.untag_workload_identity_template(WorkloadIdentityTemplateArn=template_arn, TagKeys=["cost"])
    _until(ctx, read, {"sim2real": CHECK, "lane": "a"}, "after untagging cost")
    iam.tag_workload_identity_template(WorkloadIdentityTemplateArn=template_arn, Tags=clash)
    final = _until(ctx, read, {"sim2real": CHECK, "lane": "a", "Cost": "billed"}, "after re-sending Cost")
    assert "cost" not in final, f"the lowercase key came back: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
