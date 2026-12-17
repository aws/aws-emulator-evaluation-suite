"""create-domain-with-disabled-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-with-disabled-key-rejected"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]


def _schedule_key_removal(kms, key_id: str) -> None:
    """Put the key on the 7-day deletion schedule; an existing schedule counts only once read back."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _drop_domain(ca, name: str) -> None:
    """Delete the domain and read until DescribeDomain no longer finds it."""
    try:
        ca.delete_domain(domain=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while True:
        try:
            ca.describe_domain(domain=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name!r} still described 40s after its delete")
        time.sleep(2)


def _first_grants(kms, key_id: str, budget_s: float = 60.0) -> list:
    """Poll ListGrants on the key until it lists a grant, failing after a bounded window."""
    deadline = time.monotonic() + budget_s
    while True:
        found = kms.list_grants(KeyId=key_id).get("Grants", [])
        if found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"the re-enabled key listed no grant within {budget_s}s")
        time.sleep(2)


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain refuses a customer managed key that is disabled and leaves no domain; once
    the key is enabled again the identical request creates an Active domain on it.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-create.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")

    key = kms.create_key(Description=f"sim2real-{CHECK}",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_removal(kms, k))
    kms.disable_key(KeyId=key["KeyId"])
    state = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"]
    assert state == "Disabled", f"DisableKey left the key in state {state!r}"

    domain = ctx.unique_name("sim2real-xsvc-")
    ctx.on_cleanup(lambda d=domain: _drop_domain(ca, d))

    def create():
        return ca.create_domain(domain=domain, encryptionKey=key["Arn"],
                                tags=[{"key": "sim2real", "value": CHECK}])

    disabled_refusal = ("ValidationException", "KMS key is invalid or lacks permission to create grants.")
    got = _refused(create)
    assert got == disabled_refusal, (
        f"CreateDomain on a disabled key answered {got!r}"
    )
    missing = (
        "ResourceNotFoundException",
        f"Domain not found. Domain '{domain}' owned by account '{ctx.account}' does not exist.",
    )
    absent = _refused(lambda: ca.describe_domain(domain=domain))
    assert absent == missing, f"after the refusal DescribeDomain answered {absent!r}"
    left = kms.list_grants(KeyId=key["KeyId"]).get("Grants", [])
    assert left == [], f"the refused request left grants on the disabled key: {left!r}"

    kms.enable_key(KeyId=key["KeyId"])
    # A key state change reaches other services eventually; retry the stale refusal a bounded number of times.
    for attempt in range(8):
        try:
            made = create()["domain"]
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if seen != disabled_refusal or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert (made["name"], made["status"]) == (domain, "Active"), (
        f"after EnableKey the same request made {made.get('name')!r} in {made.get('status')!r}"
    )
    read = ca.describe_domain(domain=domain)["domain"]
    assert read["encryptionKey"] == key["Arn"], (
        f"the domain reports encryptionKey {read['encryptionKey']!r}, not the re-enabled key"
    )
    service = f"codeartifact.{ctx.region}.amazonaws.com"
    holders = [g["GranteePrincipal"] for g in _first_grants(kms, key["KeyId"])]
    assert holders == [service], (
        f"after the accepted create the key's grants are held by {holders!r}, expected [{service!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
