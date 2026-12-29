"""create-user-pool-email-from-length-bound-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-user-pool-email-from-length-bound-rejected'
GROUP = 'email-configuration-validation'
SERVICES = ['cognito-idp']

_FROM_MAX = 131072
_MAILBOX = " <no-reply@example.com>"


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {str(result)[:300]!r}")


def _delete_pool(cog, pool_id: str) -> None:
    try:
        cog.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _pool_ids_named(cog, name: str) -> list:
    ids = []
    for page in cog.get_paginator("list_user_pools").paginate(MaxResults=60):
        ids.extend(p["Id"] for p in page["UserPools"] if p["Name"] == name)
    return ids


def _sender(length: int) -> str:
    """A display name padded so the whole From value is ``length`` characters."""
    return "S" * (length - len(_MAILBOX)) + _MAILBOX


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With InvalidParameterException a 131073-char email From fails its length, a 131072-char one
    fails as an invalid address, and a well-formed one fails the default sender's no-From rule;
    none makes a pool, while the same default sender without a From is created and read back.
    """
    cog = ctx.client("cognito-idp")
    refused_name = ctx.unique_name("sim2real-behav-from-refused-")

    def drop_refused():
        for leaked_id in _pool_ids_named(cog, refused_name):
            _delete_pool(cog, leaked_id)

    ctx.on_cleanup(drop_refused)
    over = _sender(_FROM_MAX + 1)
    code, msg = _refusal(lambda: cog.create_user_pool(
        PoolName=refused_name, UserPoolTags={"sim2real": "from-length"},
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "From": over}))
    assert code == "InvalidParameterException", f"a {len(over)}-char From gave {code!r}"
    want = (f"1 validation error detected: Value '{over}' at 'emailConfiguration.from' "
            f"failed to satisfy constraint: Member must have length less than or equal to {_FROM_MAX}")
    assert msg == want, f"a {len(over)}-char From was refused with {msg[:200]!r}...{msg[-120:]!r}"

    # At the bound the length holds and the address itself is what is judged.
    at_max = _sender(_FROM_MAX)
    code, msg = _refusal(lambda: cog.create_user_pool(
        PoolName=refused_name, UserPoolTags={"sim2real": "from-length"},
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "From": at_max}))
    assert (code, msg) == ("InvalidParameterException", "Provided From email address is invalid"), (
        f"a {len(at_max)}-char From gave {code!r}: {msg[:200]!r}")

    # A well-formed address passes both checks and meets the sending-account rule instead.
    sender = "Sign-in desk" + _MAILBOX
    code, msg = _refusal(lambda: cog.create_user_pool(
        PoolName=refused_name, UserPoolTags={"sim2real": "from-length"},
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "From": sender}))
    assert (code, msg) == ("InvalidParameterException",
                           "Cannot configure From email address for default email configuration"), (
        f"a well-formed From under the default sender gave {code!r}: {msg!r}")
    leaked = _pool_ids_named(cog, refused_name)
    assert leaked == [], f"a refused create still made {len(leaked)} pool(s) of that name"

    created = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-from-ok-"), UserPoolTags={"sim2real": "from-length"},
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"})["UserPool"]
    pool_id = created["Id"]
    ctx.on_cleanup(lambda: _delete_pool(cog, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), f"the pool id is {pool_id!r}"
    want_arn = f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{pool_id}"
    assert created["Arn"] == want_arn, f"the pool ARN is {created['Arn']!r}"
    stored = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]["EmailConfiguration"]
    assert stored == {"EmailSendingAccount": "COGNITO_DEFAULT"}, f"the email configuration read back as {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
