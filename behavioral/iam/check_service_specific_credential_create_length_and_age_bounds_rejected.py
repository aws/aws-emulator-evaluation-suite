"""service-specific-credential-create-length-and-age-bounds-rejected."""
from __future__ import annotations

import re
from datetime import timedelta

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'service-specific-credential-create-length-and-age-bounds-rejected'
GROUP = 'validation'
SERVICES = ['iam']

_SERVICE = "bedrock.amazonaws.com"
_MAX_AGE_DAYS = 36600
_CRED_ID = re.compile(r"^\w{20,128}$")


def _refusal(fn) -> tuple[str, str, int]:
    """Code, message and HTTP status of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err["Message"], status
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_credentials(iam, user: str) -> list[dict]:
    """Every service-specific credential the user holds for the API-key service, all pages."""
    found: list[dict] = []
    marker = None
    while True:
        kwargs = {"UserName": user, "ServiceName": _SERVICE}
        if marker:
            kwargs["Marker"] = marker
        page = iam.list_service_specific_credentials(**kwargs)
        found.extend(page["ServiceSpecificCredentials"])
        if not page.get("IsTruncated"):
            return found
        marker = page["Marker"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateServiceSpecificCredential refuses a 65-character UserName and a CredentialAgeDays of
    36601 with ValidationError and creates nothing; at 64 characters and 36600 days it issues an
    API key that expires 36600 days after it was created.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateServiceSpecificCredential.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html
    """
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-behav-ssc-")
    user = (base + "0" * 64)[:64]
    too_long = user + "0"
    assert len(user) == 64 and len(too_long) == 65, (len(user), len(too_long))

    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))

    code, msg, status = _refusal(
        lambda: iam.create_service_specific_credential(
            UserName=too_long, ServiceName=_SERVICE, CredentialAgeDays=_MAX_AGE_DAYS
        )
    )
    assert (code, status) == ("ValidationError", 400), f"65-character UserName gave {code!r} {status!r}"
    assert msg == (
        "1 validation error detected: Value at 'userName' failed to satisfy constraint: "
        "Member must have length less than or equal to 64"
    ), f"65-character UserName message was {msg!r}"

    code, msg, status = _refusal(
        lambda: iam.create_service_specific_credential(
            UserName=user, ServiceName=_SERVICE, CredentialAgeDays=_MAX_AGE_DAYS + 1
        )
    )
    assert (code, status) == ("ValidationError", 400), f"CredentialAgeDays 36601 gave {code!r} {status!r}"
    assert msg == (
        "1 validation error detected: Value at 'credentialAgeDays' failed to satisfy constraint: "
        "Member must have value less than or equal to 36600"
    ), f"CredentialAgeDays 36601 message was {msg!r}"

    before = _own_credentials(iam, user)
    assert before == [], f"the refused creates left credentials behind: {len(before)} found"

    created = iam.create_service_specific_credential(
        UserName=user, ServiceName=_SERVICE, CredentialAgeDays=_MAX_AGE_DAYS
    )["ServiceSpecificCredential"]
    cred_id = created["ServiceSpecificCredentialId"]
    ctx.on_cleanup(
        _teardown(
            lambda cid=cred_id: iam.delete_service_specific_credential(
                UserName=user, ServiceSpecificCredentialId=cid
            ),
            "NoSuchEntity",
        )
    )
    assert _CRED_ID.match(cred_id), f"credential id has shape length {len(cred_id)}, not \\w{{20,128}}"
    assert created["UserName"] == user, "the created credential names another user"
    assert created["ServiceName"] == _SERVICE, f"ServiceName was {created['ServiceName']!r}"
    assert created["Status"] == "Active", f"Status was {created['Status']!r}"
    assert bool(created.get("ServiceCredentialSecret")), "the API key secret was not returned"
    age = created["ExpirationDate"] - created["CreateDate"]
    assert abs(age - timedelta(days=_MAX_AGE_DAYS)) <= timedelta(minutes=5), (
        f"ExpirationDate is {age!r} after CreateDate, not {_MAX_AGE_DAYS} days"
    )

    listed = [c for c in _own_credentials(iam, user) if c["ServiceSpecificCredentialId"] == cred_id]
    assert len(listed) == 1, f"the new credential appears {len(listed)} times in the user's list"
    assert listed[0]["ExpirationDate"] == created["ExpirationDate"], (
        f"listed ExpirationDate {listed[0]['ExpirationDate']!r} differs from the created "
        f"{created['ExpirationDate']!r}"
    )
    assert "ServiceCredentialSecret" not in listed[0], "the list read carries the API key secret"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
