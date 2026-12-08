"""list-user-policies-unissued-marker-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-user-policies-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["iam"]

_USER_ARN = re.compile(r"^arn:aws[\w-]*:iam::\d{12}:user/.+$")
# Well-formed for the Marker member (printable, 1-320 chars) but never returned by any listing.
_UNISSUED = "resume-from-here-0001"


def _gone_ok(undo):
    """A cleanup that treats only NoSuchEntity as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return 60.0 if left is None else max(10.0, min(90.0, left - 30.0))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListUserPolicies refuses a Marker it never issued with ValidationError, while the Marker
    its own truncated page returned resumes the listing of the same user.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-upolmk-")
    created = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_user(UserName=user)))
    assert _USER_ARN.match(created["Arn"]), f"CreateUser returned an Arn of unexpected shape: {created['Arn']!r}"

    doc = json.dumps({"Version": "2012-10-17",
                      "Statement": [{"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"}]})
    names = ["guard-a", "guard-b"]
    for policy in names:
        iam.put_user_policy(UserName=user, PolicyName=policy, PolicyDocument=doc)
        ctx.on_cleanup(_gone_ok(lambda p=policy: iam.delete_user_policy(UserName=user, PolicyName=p)))

    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        visible = sorted(iam.list_user_policies(UserName=user)["PolicyNames"])
        if visible == names:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"an unpaged ListUserPolicies never showed {names!r}; last {visible!r}")
        time.sleep(1)

    first = iam.list_user_policies(UserName=user, MaxItems=1)
    assert first["IsTruncated"] is True and first.get("Marker"), (
        f"a MaxItems=1 page over two policies returned no continuation: {first!r}"
    )
    rest = iam.list_user_policies(UserName=user, Marker=first["Marker"])
    assert sorted(first["PolicyNames"] + rest["PolicyNames"]) == names, (
        f"the issued Marker resumed to {rest['PolicyNames']!r} after {first['PolicyNames']!r}"
    )

    got = _refusal(lambda: iam.list_user_policies(UserName=user, Marker=_UNISSUED))
    assert got == ("ValidationError", "Invalid Marker."), f"an unissued Marker was answered with {got!r}"

    after = iam.list_user_policies(UserName=user)
    assert sorted(after["PolicyNames"]) == names, (
        f"after the refused call the user lists {after['PolicyNames']!r}, expected {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
