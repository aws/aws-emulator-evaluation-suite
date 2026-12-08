"""acquire-role-changed-value-keeps-first-rendering."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'acquire-role-changed-value-keeps-first-rendering'
GROUP = 'roles'
SERVICES = ['iam']

_TEMPLATE = "arn:aws:iam::aws:role-template/rds.amazonaws.com/AmazonRDSExportToS3RoleTemplate:1"
_POLICY = "RDSExportPolicy"
_CHANGED_MSG = (
    "A role with this name exists but was created with different parameters. "
    "Pass a unique roleName to create a new role."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, HTTP status, message) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError(f"expected AcquireRole to be refused, but it returned {result!r}")


def _values(role: str, account: str, bucket: str) -> dict:
    return {
        "RoleName": {"Values": [role]},
        "accountId": {"Values": [account]},
        "bucketName": {"Values": [bucket]},
    }


def _drop_role(iam, role: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity")()
    iam.delete_role(RoleName=role)


def _resources(iam, role: str) -> list:
    doc = iam.get_role_policy(RoleName=role, PolicyName=_POLICY)["PolicyDocument"]
    if isinstance(doc, str):
        doc = json.loads(doc)
    return [r for st in doc["Statement"] for r in st["Resource"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Re-acquiring a template role with identical values returns the same role, while a changed
    value is refused with 409 NameConflict and leaves the first rendering's inline policy intact.
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    role = ctx.unique_name("sim2real-behav-tmplrole-")
    bucket = role
    other_bucket = f"{bucket}-b"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    first = iam.acquire_role(TemplateArn=_TEMPLATE, ReplacementValues=_values(role, ctx.account, bucket))
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    role_id = first["Role"]["RoleId"]
    assert re.fullmatch(r"AROA[A-Z0-9]+", role_id), f"RoleId has an unexpected shape: {len(role_id)} chars"
    assert first["Role"]["Arn"] == f"arn:aws:iam::{ctx.account}:role/service-role/{role}", (
        f"Arn {first['Role']['Arn']!r} is not the template's /service-role/ path for this role name"
    )

    again = iam.acquire_role(TemplateArn=_TEMPLATE, ReplacementValues=_values(role, ctx.account, bucket))
    assert again["Role"]["RoleId"] == role_id, "an identical AcquireRole returned a different role"

    code, status, msg = _refusal(
        lambda: iam.acquire_role(
            TemplateArn=_TEMPLATE, ReplacementValues=_values(role, ctx.account, other_bucket)
        )
    )
    assert code == "NameConflict", f"a changed bucketName for an existing template role gave {code!r}"
    assert status == 409, f"NameConflict came with HTTP {status!r}, expected 409"
    assert msg == _CHANGED_MSG, f"NameConflict message was {msg!r}"

    held = iam.get_role(RoleName=role)["Role"]
    assert held["RoleId"] == role_id, "the refused call replaced the role"
    assert held.get("SourceRoleTemplate", {}).get("TemplateArn") == _TEMPLATE, (
        f"GetRole SourceRoleTemplate was {held.get('SourceRoleTemplate')!r}"
    )
    expected = [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]
    got = _resources(iam, role)
    assert got == expected, f"inline policy resources after the refusal were {got!r}, expected {expected!r}"
    names = iam.list_role_policies(RoleName=role)["PolicyNames"]
    assert names == [_POLICY], f"inline policies after the refusal were {names!r}"

    restored = iam.acquire_role(TemplateArn=_TEMPLATE, ReplacementValues=_values(role, ctx.account, bucket))
    assert restored["Role"]["RoleId"] == role_id, "the original values no longer return the same role"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
