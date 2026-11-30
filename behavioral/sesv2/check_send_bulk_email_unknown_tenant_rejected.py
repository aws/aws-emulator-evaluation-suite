"""send-bulk-email-unknown-tenant-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-email-unknown-tenant-rejected"
GROUP = "tenants"
SERVICES = ["sesv2"]

_TO = "success@simulator.amazonses.com"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _refusal_settles_on(call, code: str, *, budget_s: float = 90.0) -> tuple[str, str]:
    """Repeat ``call`` until it is refused with ``code``; a tenant delete can reach sends late."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        seen = _refusal(call)
        if seen[0] == code or time.monotonic() >= deadline:
            return seen
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """SendBulkEmail naming a tenant that does not exist is refused with NotFoundException naming
    the tenant and account, ahead of the sender check; a live tenant passes to the sender check,
    and once that tenant is deleted the identical bulk send is refused the same way.
    """
    sesv2 = ctx.client("sesv2")
    sender = f"{ctx.unique_name('sim2real-bulkten-')}@example.com"
    live = ctx.unique_name("sim2real-bulkten-live-")
    ghost = ctx.unique_name("sim2real-bulkten-ghost-")

    sesv2.create_tenant(TenantName=live, Tags=[{"Key": "sim2real", "Value": CHECK}])

    def drop_live() -> None:
        try:
            sesv2.delete_tenant(TenantName=live)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(drop_live)

    def bulk(tenant: str):
        return lambda: sesv2.send_bulk_email(
            FromEmailAddress=sender,
            TenantName=tenant,
            DefaultContent={
                "Template": {
                    "TemplateContent": {"Subject": "Digest {{w}}", "Text": "Weekly digest {{w}}"},
                    "TemplateData": '{"w": "12"}',
                }
            },
            BulkEmailEntries=[{"Destination": {"ToAddresses": [_TO]}}],
        )

    def not_found(tenant: str) -> tuple[str, str]:
        return "NotFoundException", f"Tenant {tenant} for AwsAccountId {ctx.account} not found."

    unverified = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {sender}",
    )

    control = _refusal(bulk(live))
    assert control == unverified, (
        f"with the live tenant {live!r}, SendBulkEmail should resolve it and reach the sender "
        f"check ({unverified!r}), got {control!r}"
    )

    refused = _refusal(bulk(ghost))
    assert refused == not_found(ghost), (
        f"SendBulkEmail naming the unknown tenant {ghost!r} answered {refused!r}, "
        f"expected {not_found(ghost)!r}"
    )

    read = _refusal(lambda: sesv2.get_tenant(TenantName=ghost))
    expected_read = ("NotFoundException", f"The requested tenant <{ghost}> does not exist.")
    assert read == expected_read, (
        f"GetTenant for {ghost!r} after the refused send answered {read!r}, expected {expected_read!r}"
    )

    sesv2.delete_tenant(TenantName=live)
    after = _refusal_settles_on(bulk(live), "NotFoundException")
    assert after == not_found(live), (
        f"after deleting {live!r}, the bulk send that resolved it answered {after!r}, "
        f"expected {not_found(live)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
