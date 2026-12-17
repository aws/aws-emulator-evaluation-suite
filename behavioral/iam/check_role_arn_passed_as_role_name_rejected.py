"""role-arn-passed-as-role-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-arn-passed-as-role-name-rejected"
GROUP = "name_versus_arn"
SERVICES = ["iam"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
})

_PATTERN_MSG = (
    "The specified value for roleName is invalid. It must contain only alphanumeric "
    "characters and/or the following: +=,.@_-"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (Code, Message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed_arn(iam, path: str, name: str) -> str:
    """The Arn ListRoles publishes for ``name`` under ``path``, polled until it is listed."""
    for attempt in range(10):
        pages = iam.get_paginator("list_roles").paginate(PathPrefix=path)
        arns = {r["RoleName"]: r["Arn"] for page in pages for r in page["Roles"]}
        if name in arns:
            return arns[name]
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"ListRoles under the check's path never listed {name!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role's own ARN passed as RoleName to GetRole, UpdateRole and DeleteRole is refused by the
    name pattern and changes nothing; the same calls given the role's name then succeed.
    """
    iam = ctx.client("iam")
    path = f"/{ctx.unique_name('s2r')}/"
    name = ctx.unique_name("sim2real-ra-")
    iam.create_role(RoleName=name, Path=path, AssumeRolePolicyDocument=_TRUST,
                    Description="original", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    arn = _listed_arn(iam, path, name)
    assert iam.get_role(RoleName=name)["Role"]["Arn"] == arn, "GetRole and ListRoles disagree on Arn"

    refused = {
        "GetRole": _refusal(lambda: iam.get_role(RoleName=arn)),
        "UpdateRole": _refusal(lambda: iam.update_role(RoleName=arn, Description="changed")),
        "DeleteRole": _refusal(lambda: iam.delete_role(RoleName=arn)),
    }
    for op, (code, msg) in refused.items():
        assert code == "ValidationError", f"{op} given the role ARN answered {code!r}: {msg!r}"
        assert msg == _PATTERN_MSG, f"{op} given the role ARN answered the message {msg!r}"

    role = iam.get_role(RoleName=name)["Role"]
    assert role["Description"] == "original", (
        f"the refused UpdateRole changed Description to {role['Description']!r}"
    )
    assert _listed_arn(iam, path, name) == arn, "the role left ListRoles after a refused delete"

    iam.update_role(RoleName=name, Description="changed")
    after = iam.get_role(RoleName=name)["Role"]["Description"]
    assert after == "changed", f"UpdateRole by name left Description {after!r}"

    iam.delete_role(RoleName=name)
    code, msg = _refusal(lambda: iam.get_role(RoleName=name))
    assert code == "NoSuchEntity", f"GetRole after DeleteRole by name answered {code!r}: {msg!r}"
    assert name in msg and "cannot be found" in msg, (
        f"GetRole after DeleteRole by name answered the message {msg!r}"
    )
    code, msg = _refusal(lambda: iam.update_role(RoleName=name, Description="after delete"))
    assert code == "NoSuchEntity", f"UpdateRole after DeleteRole by name answered {code!r}: {msg!r}"
    for attempt in range(10):
        pages = iam.get_paginator("list_roles").paginate(PathPrefix=path)
        if name not in {r["RoleName"] for page in pages for r in page["Roles"]}:
            break
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    else:
        raise AssertionError("ListRoles under the check's path still lists the deleted role")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
