"""create-user-pool-name-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-pool-name-length-bounds-rejected"
GROUP = "input-validation"
SERVICES = ["cognito-idp"]

# Fixed, run-independent names for the refused creates, so the asserted message is stable.
_TOO_LONG = "sim2real-" + "q" * 120
_PATTERN = r"[\w\s+=,.@-]+"


def _refusal(fn, undo):
    """(code, message) of the refusal; on an unexpected success, delete what was made and raise."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    undo(made)
    raise AssertionError(f"expected a refusal, but the create succeeded: {made['UserPool']['Id']!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pool_names(idp) -> list[str]:
    names: list[str] = []
    kwargs = {"MaxResults": 60}
    for _ in range(100):
        page = idp.list_user_pools(**kwargs)
        names.extend(p["Name"] for p in page["UserPools"])
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("ListUserPools did not finish paginating within 100 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateUserPool accepts a PoolName of 1 and of 128 characters and refuses 0 and 129 with
    InvalidParameterException naming the length bound; no pool is created by a refused name.
    """
    idp = ctx.client("cognito-idp")
    raw = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    def _drop(made):
        idp.delete_user_pool(UserPoolId=made["UserPool"]["Id"])

    at_max = ctx.unique_name("sim2real-plen-")
    at_max = at_max + "m" * (128 - len(at_max))
    for name in (at_max, "z"):
        pool = idp.create_user_pool(
            PoolName=name, UserPoolTier="LITE", UserPoolTags={"sim2real": CHECK}
        )["UserPool"]
        ctx.on_cleanup(
            _teardown(lambda pid=pool["Id"]: idp.delete_user_pool(UserPoolId=pid),
                      "ResourceNotFoundException")
        )
        got = idp.describe_user_pool(UserPoolId=pool["Id"])["UserPool"]["Name"]
        assert got == name, f"a {len(name)}-character name was stored as {len(got)} characters"

    code, message = _refusal(
        lambda: idp.create_user_pool(
            PoolName=_TOO_LONG, UserPoolTier="LITE", UserPoolTags={"sim2real": CHECK}
        ),
        _drop,
    )
    assert code == "InvalidParameterException", f"a 129-character PoolName gave {code!r}"
    expected = (
        f"1 validation error detected: Value '{_TOO_LONG}' at 'poolName' failed to satisfy "
        "constraint: Member must have length less than or equal to 128"
    )
    assert message == expected, f"a 129-character PoolName gave message {message!r}"

    code, message = _refusal(
        lambda: raw.create_user_pool(
            PoolName="", UserPoolTier="LITE", UserPoolTags={"sim2real": CHECK}
        ),
        _drop,
    )
    assert code == "InvalidParameterException", f"an empty PoolName gave {code!r}"
    expected = (
        "2 validation errors detected: Value '' at 'poolName' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_PATTERN}; Value '' at 'poolName' "
        "failed to satisfy constraint: Member must have length greater than or equal to 1"
    )
    assert message == expected, f"an empty PoolName gave message {message!r}"

    # A list read after a create converges; poll until the accepted pool shows.
    names = _pool_names(idp)
    for delay in (1, 2, 4, 8):
        if at_max in names:
            break
        time.sleep(delay)
        names = _pool_names(idp)
    assert at_max in names, "the accepted 128-character pool never appeared in ListUserPools"
    assert _TOO_LONG not in names, "the refused 129-character name is listed by ListUserPools"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
