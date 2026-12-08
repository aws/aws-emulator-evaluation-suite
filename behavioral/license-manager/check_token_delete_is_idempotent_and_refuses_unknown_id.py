"""token-delete-is-idempotent-and-refuses-unknown-id."""
from __future__ import annotations

import datetime as dt
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "token-delete-is-idempotent-and-refuses-unknown-id"
GROUP = "tokens"
SERVICES = ["license-manager"]


def _paced(fn, attempts: int = 6):
    """Run ``fn``; on the service's rate refusal wait and retry, giving up after ``attempts``."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RateLimitExceededException" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _undo(fn, *gone_codes: str):
    """Cleanup for ``fn`` that returns quietly only on ``gone_codes`` and raises on any other error."""

    def call() -> None:
        try:
            _paced(fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _statuses(lm, license_arn: str) -> dict:
    """TokenId -> Status for every token ListTokens returns under one license ARN filter."""
    out: dict = {}
    req = {"Filters": [{"Name": "LicenseArns", "Values": [license_arn]}]}
    while True:
        page = _paced(lambda: lm.list_tokens(**req))
        out.update({t["TokenId"]: t.get("Status") for t in page.get("Tokens", [])})
        if not page.get("NextToken"):
            return out
        req["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A deleted refresh token stays in its license's ListTokens view as DELETED beside an AVAILABLE
    sibling; deleting it again succeeds and changes nothing, while an id never issued is refused as invalid.
    """
    lm = ctx.client("license-manager")
    begin = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    iso = "%Y-%m-%dT%H:%M:%SZ"

    created = _paced(lambda: lm.create_license(
        LicenseName=ctx.unique_name("sim2real-behav-lm-dtok-"),
        ProductName="sim2real-behav-lm-dtok-product",
        ProductSKU=ctx.unique_name("sim2real-behav-lm-dtoksku-"),
        Issuer={"Name": ctx.unique_name("sim2real-behav-lm-dtokiss-")},
        HomeRegion=ctx.region,
        Validity={"Begin": begin.strftime(iso), "End": (begin + dt.timedelta(days=2)).strftime(iso)},
        Entitlements=[{"Name": "Users", "Unit": "Count", "MaxCount": 2, "AllowCheckIn": True}],
        Beneficiary=ctx.account,
        ConsumptionConfiguration={"RenewType": "None",
                                  "ProvisionalConfiguration": {"MaxTimeToLiveInMinutes": 30}},
        ClientToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    license_arn, version = created["LicenseArn"], created["Version"]
    ctx.on_cleanup(_undo(lambda a=license_arn, v=version: lm.delete_license(
        LicenseArn=a, SourceVersion=v), "ResourceNotFoundException"))
    assert created["Status"] == "AVAILABLE", f"CreateLicense reported status {created['Status']!r}"

    ids = []
    for _ in range(2):
        tok = _paced(lambda: lm.create_token(LicenseArn=license_arn, ExpirationInDays=1,
                                             ClientToken=str(uuid.uuid4())))
        ctx.on_cleanup(_undo(lambda t=tok["TokenId"]: lm.delete_token(TokenId=t),
                             "ResourceNotFoundException"))
        ids.append(tok["TokenId"])
    doomed, kept = ids
    assert doomed != kept, "two CreateToken calls returned the same TokenId"

    before = _statuses(lm, license_arn)
    assert before == {doomed: "AVAILABLE", kept: "AVAILABLE"}, (
        f"before the delete the license's tokens had statuses {sorted(before.values())!r} "
        f"over {len(before)} id(s); expected two AVAILABLE"
    )

    _paced(lambda: lm.delete_token(TokenId=doomed))

    # The listing may show the delete late; read until the deleted token leaves AVAILABLE.
    deadline = time.monotonic() + 60
    while True:
        after = _statuses(lm, license_arn)
        if after.get(doomed) != "AVAILABLE" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert after == {doomed: "DELETED", kept: "AVAILABLE"}, (
        f"after deleting one token the license lists {len(after)} token(s); deleted one: "
        f"{after.get(doomed)!r}, sibling: {after.get(kept)!r}; expected DELETED and AVAILABLE"
    )

    _paced(lambda: lm.delete_token(TokenId=doomed))
    again = _statuses(lm, license_arn)
    assert again == {doomed: "DELETED", kept: "AVAILABLE"}, (
        f"after a second delete the deleted token is {again.get(doomed)!r} and the sibling "
        f"{again.get(kept)!r}; expected DELETED and AVAILABLE, unchanged"
    )

    never = str(uuid.uuid4())
    try:
        _paced(lambda: lm.delete_token(TokenId=never))
    except ClientError as exc:
        # Mask the per-run id so the message is graded by its template.
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"].replace(never, "<id>"))
    else:
        raise AssertionError("DeleteToken of an id that was never issued succeeded")
    want = ("InvalidParameterValueException", "Invalid Token ID <id>.")
    assert got == want, f"deleting a never-issued token was refused with {got!r}, expected {want!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
