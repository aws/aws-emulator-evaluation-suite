"""workload-identity-provider-trust-domain-taken-refused."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'workload-identity-provider-trust-domain-taken-refused'
GROUP = 'validation'
SERVICES = ['iam']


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


def _names(iam) -> set[str]:
    """Every provider name in the ACCOUNT collection, across all pages."""
    names, marker = set(), None
    while True:
        kwargs = {"ResourceScope": "ACCOUNT"}
        if marker:
            kwargs["Marker"] = marker
        page = iam.list_workload_identity_providers(**kwargs)
        names |= {p["ProviderName"] for p in page["WorkloadIdentityProviders"]}
        if not page.get("IsTruncated"):
            return names
        marker = page["Marker"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second workload identity provider claiming a trust domain another provider in the
    account already holds is refused and not created, while the same second provider with
    a trust domain of its own is created.
    """
    iam = ctx.client("iam")
    holder = ctx.unique_name("sim2real-behav-wipd-")
    rival = ctx.unique_name("sim2real-behav-wipr-")
    taken = f"{ctx.unique_name('held-').lower()}.example.org"
    free = f"{ctx.unique_name('spare-').lower()}.example.org"
    holder_arn = f"arn:aws:iam::{ctx.account}:workload-identity-provider/{holder}"
    rival_arn = f"arn:aws:iam::{ctx.account}:workload-identity-provider/{rival}"

    iam.create_workload_identity_provider(
        ProviderName=holder, Scheme="SPIFFE", WorkloadIdentityDomain=taken,
        ResourceScope="ACCOUNT",
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_workload_identity_provider(WorkloadIdentityProviderArn=holder_arn),
        "NoSuchEntity",
    ))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_workload_identity_provider(WorkloadIdentityProviderArn=rival_arn),
        "NoSuchEntity",
    ))

    code, message = _error(lambda: iam.create_workload_identity_provider(
        ProviderName=rival, Scheme="SPIFFE", WorkloadIdentityDomain=taken,
        ResourceScope="ACCOUNT",
    ))
    assert (code, message) == ("EntityAlreadyExists", (
        f"Workload Identity Provider with workload identity domain {taken} already exists."
    )), (
        f"a provider claiming a taken trust domain gave {code!r} {message!r}"
    )
    code, message = _error(
        lambda: iam.get_workload_identity_provider(WorkloadIdentityProviderArn=rival_arn)
    )
    assert (code, message) == (
        "NoSuchEntity", f"The Workload Identity Provider with name {rival} cannot be found."
    ), f"reading the refused provider gave {code!r} {message!r}"

    created = iam.create_workload_identity_provider(
        ProviderName=rival, Scheme="SPIFFE", WorkloadIdentityDomain=free,
        ResourceScope="ACCOUNT",
    )
    assert created["Arn"] == rival_arn, f"the control provider's ARN was {created['Arn']!r}"
    assert created["WorkloadIdentityDomain"] == free, (
        f"the control provider's domain came back as {created['WorkloadIdentityDomain']!r}"
    )
    holder_read = iam.get_workload_identity_provider(WorkloadIdentityProviderArn=holder_arn)
    assert holder_read["WorkloadIdentityDomain"] == taken, (
        f"the holder's domain changed to {holder_read['WorkloadIdentityDomain']!r}"
    )

    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        names = _names(iam)
        if {holder, rival} <= names or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert {holder, rival} <= names, (
        f"the ACCOUNT list holds the holder: {holder in names}, the control: {rival in names}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
