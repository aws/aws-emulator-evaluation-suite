"""workload-identity-provider-name-reused-after-deletion-gets-new-id."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'workload-identity-provider-name-reused-after-deletion-gets-new-id'
GROUP = 'lifecycle'
SERVICES = ['iam']

_PROVIDER_ID = re.compile(r"^AWPA\w{12,124}$")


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_deleted(iam, task_id: str, ctx) -> dict:
    """Poll the deletion task until it is SUCCEEDED, failing on FAILED or the deadline."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(10.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        status = iam.get_workload_identity_provider_deletion_status(DeletionTaskId=task_id)
        if status["Status"] == "SUCCEEDED":
            return status
        assert status["Status"] != "FAILED", f"the provider deletion failed: {status!r}"
        assert time.monotonic() < deadline, (
            f"the provider deletion was still {status['Status']!r} after {cap:.0f}s"
        )
        time.sleep(2)


def _listed(iam, name: str) -> list[dict]:
    """Every ACCOUNT-scope list entry named ``name``, across all pages."""
    found, marker = [], None
    while True:
        kwargs = {"ResourceScope": "ACCOUNT"}
        if marker:
            kwargs["Marker"] = marker
        page = iam.list_workload_identity_providers(**kwargs)
        found += [p for p in page["WorkloadIdentityProviders"] if p["ProviderName"] == name]
        if not page.get("IsTruncated"):
            return found
        marker = page["Marker"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once a workload identity provider's deletion has succeeded, its name and trust domain
    can be claimed again; the new provider keeps the ARN but gets a new provider id and a new
    issuer URI, and the account lists only the new one under that name.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-wip-")
    domain = f"{ctx.unique_name('reuse-').lower()}.example.org"
    arn = f"arn:aws:iam::{ctx.account}:workload-identity-provider/{name}"

    def create() -> dict:
        return iam.create_workload_identity_provider(
            ProviderName=name, Scheme="SPIFFE", WorkloadIdentityDomain=domain,
            ResourceScope="ACCOUNT",
        )

    first = create()
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_workload_identity_provider(WorkloadIdentityProviderArn=arn),
        "NoSuchEntity",
    ))
    assert first["Arn"] == arn, f"the first provider's ARN was {first['Arn']!r}, expected {arn!r}"
    first_id = first["ProviderId"]
    assert _PROVIDER_ID.match(first_id), f"the first provider id {first_id!r} is not AWPA-prefixed"
    first_issuer = first["OutboundSigners"]["OidcIssuerUri"]
    assert first_issuer.startswith("https://"), f"the first issuer URI was {first_issuer!r}"

    task_id = iam.delete_workload_identity_provider(WorkloadIdentityProviderArn=arn)[
        "DeletionTaskId"
    ]
    assert task_id, f"the delete returned the deletion task id {task_id!r}"
    status = _wait_deleted(iam, task_id, ctx)
    assert status["WorkloadIdentityProviderArn"] == arn, (
        f"the deletion task names {status['WorkloadIdentityProviderArn']!r}, expected {arn!r}"
    )
    code, message = _error(
        lambda: iam.get_workload_identity_provider(WorkloadIdentityProviderArn=arn)
    )
    assert (code, message) == (
        "NoSuchEntity", f"The Workload Identity Provider with name {name} cannot be found."
    ), f"reading the deleted provider gave {code!r} {message!r}"

    second = create()
    assert second["Arn"] == arn, f"the reused name's ARN was {second['Arn']!r}, expected {arn!r}"
    second_id = second["ProviderId"]
    assert _PROVIDER_ID.match(second_id), f"the second provider id {second_id!r} is not AWPA-prefixed"
    assert second_id != first_id, "the provider created under the reused name kept the old provider id"
    second_issuer = second["OutboundSigners"]["OidcIssuerUri"]
    assert second_issuer.startswith("https://"), f"the second issuer URI was {second_issuer!r}"
    assert second_issuer != first_issuer, (
        "the provider created under the reused name kept the old issuer URI"
    )
    assert second["WorkloadIdentityDomain"] == domain, (
        f"the reused trust domain came back as {second['WorkloadIdentityDomain']!r}"
    )

    read = iam.get_workload_identity_provider(WorkloadIdentityProviderArn=arn)
    assert read["ProviderId"] == second_id, (
        f"GetWorkloadIdentityProvider returned id {read['ProviderId']!r}, not the new provider's"
    )
    assert read["OutboundSigners"]["OidcIssuerUri"] == second_issuer, (
        f"GetWorkloadIdentityProvider returned issuer {read['OutboundSigners']['OidcIssuerUri']!r}"
    )
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        entries = _listed(iam, name)
        if [e["ProviderId"] for e in entries] == [second_id] or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert [e["ProviderId"] for e in entries] == [second_id], (
        f"the ACCOUNT list holds {len(entries)} entries under the name, "
        f"the new provider's id among them: {any(e['ProviderId'] == second_id for e in entries)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
