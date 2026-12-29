"""trust-bundles-of-a-deleted-workload-identity-provider-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trust-bundles-of-a-deleted-workload-identity-provider-rejected"
GROUP = "workload-identity"
SERVICES = ["sts"]

_MISSING = "The specified workload identity provider does not exist."
_TASK_ID = re.compile(r"(?=.{1,1000}\Z)[A-Za-z0-9+/]+={0,2}")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _await_deletion(iam, task_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = iam.get_workload_identity_provider_deletion_status(DeletionTaskId=task_id)["Status"]
        if status == "SUCCEEDED":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"provider deletion ended {status!r}")
        time.sleep(2)


def _delete_provider(iam, arn: str) -> None:
    try:
        task = iam.delete_workload_identity_provider(WorkloadIdentityProviderArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    _await_deletion(iam, task["DeletionTaskId"], 120.0)


def _poll(ctx, read, done, *, cap_s: float = 120.0):
    """``read()`` until ``done(result)``, bounded by the check's remaining time."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30))
    deadline, delay = time.monotonic() + cap, 1.0
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {cap:.0f}s; last read {result!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _bundle_or_code(sts, arn: str):
    try:
        return sts.get_trust_bundles(ProviderArn=arn)["TrustBundles"]
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] != "ResourceNotFoundException":
            raise
        return err["Code"], err.get("Message")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once its deletion task reports SUCCEEDED, a provider's trust bundles are refused with
    ResourceNotFoundException, exactly as for a name never created, while a live sibling's still serve;
    a value that is not an ARN is ValidationError."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    gone_name = ctx.unique_name("sim2real-wid-").lower()
    kept_name = ctx.unique_name("sim2real-wik-").lower()
    providers = {}
    for name in (gone_name, kept_name):
        arn = iam.create_workload_identity_provider(
            ProviderName=name,
            Scheme="SPIFFE",
            WorkloadIdentityDomain=f"{name}.example.org",
            Tags=[{"Key": "sim2real", "Value": "trust-bundle-deleted"}],
        )["Arn"]
        ctx.on_cleanup(lambda a=arn: _delete_provider(iam, a))
        assert arn == f"arn:aws:iam::{ctx.account}:workload-identity-provider/{name}", (
            f"created provider ARN {arn!r} for {name!r}"
        )
        providers[name] = arn

    def _served(result):
        return isinstance(result, list)

    # Positive control: both providers serve a bundle for their own domain.
    for name, arn in providers.items():
        bundles = _poll(ctx, lambda a=arn: _bundle_or_code(sts, a), _served)
        assert [b["TrustDomain"] for b in bundles] == [f"{name}.example.org"], (
            f"bundle domains {[b['TrustDomain'] for b in bundles]!r} for {name!r}"
        )

    gone_arn = providers[gone_name]
    task_id = iam.delete_workload_identity_provider(WorkloadIdentityProviderArn=gone_arn)[
        "DeletionTaskId"
    ]
    assert isinstance(task_id, str) and _TASK_ID.fullmatch(task_id), (
        f"deletion task id {task_id!r} is not an opaque base64 token of 1-1000 characters"
    )
    _await_deletion(iam, task_id, 120.0)

    refused = _poll(ctx, lambda: _bundle_or_code(sts, gone_arn), lambda r: not _served(r))
    assert refused == ("ResourceNotFoundException", _MISSING), (
        f"the deleted provider's bundles answered {refused!r}"
    )
    code, message = _refusal(lambda: iam.get_workload_identity_provider(
        WorkloadIdentityProviderArn=gone_arn
    ))
    gone_message = f"The Workload Identity Provider with name {gone_name} cannot be found."
    assert (code, message) == ("NoSuchEntity", gone_message), (
        f"reading the deleted provider gave {(code, message)!r}"
    )

    never = f"arn:aws:iam::{ctx.account}:workload-identity-provider/{gone_name}-never"
    assert _refusal(lambda: sts.get_trust_bundles(ProviderArn=never)) == (
        "ResourceNotFoundException", _MISSING
    ), "a provider ARN never created must be refused the same way as a deleted one"

    code, message = _refusal(lambda: sts.get_trust_bundles(ProviderArn=f"{gone_name}-not-an-arn"))
    assert (code, message) == ("ValidationError", "ProviderArn is not a valid ARN."), (
        f"a non-ARN ProviderArn gave {(code, message)!r}"
    )

    # The sibling the delete did not name keeps serving its bundle.
    kept = _bundle_or_code(sts, providers[kept_name])
    assert _served(kept) and [b["TrustDomain"] for b in kept] == [f"{kept_name}.example.org"], (
        f"the surviving provider's bundles answered {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
