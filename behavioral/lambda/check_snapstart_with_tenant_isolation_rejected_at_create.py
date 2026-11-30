"""snapstart-with-tenant-isolation-rejected-at-create."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapstart-with-tenant-isolation-rejected-at-create"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_PER_TENANT = {"TenantIsolationMode": "PER_TENANT"}
_SNAPSTART = {"ApplyOn": "PublishedVersions"}


def _artifact() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", "def main(event, context):\n    return event\n")
    return buf.getvalue()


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


def _create(ctx, lam, name: str, role_arn: str, **extra) -> dict | ClientError:
    """CreateFunction; returns the created configuration (cleanup registered) or the refusal.

    Retries only while the fresh role is not yet assumable by Lambda.
    """
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.main", Role=role_arn,
                Code={"ZipFile": _artifact()}, Tags={"sim2real": CHECK}, **extra,
            )
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assume" in msg:
                # IAM propagation: a just-created role is briefly not assumable by Lambda.
                time.sleep(min(2 ** attempt, 10))
                continue
            return exc
        ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                                 "ResourceNotFoundException"))
        return made
    raise AssertionError("the execution role never became assumable by Lambda")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses SnapStart together with PER_TENANT isolation and creates nothing,
    while each setting alone is accepted on the same runtime.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation.html
    """
    lam, iam = ctx.client("lambda"), ctx.client("iam")
    role = ctx.unique_name("sim2real-behav-tsnap-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    snap_only = _create(ctx, lam, ctx.unique_name("sim2real-behav-tsnap-s-"), role_arn,
                        SnapStart=_SNAPSTART)
    assert isinstance(snap_only, dict), f"SnapStart alone was refused: {snap_only!r}"
    assert snap_only["SnapStart"]["ApplyOn"] == "PublishedVersions", (
        f"SnapStart alone reports {snap_only['SnapStart']!r}"
    )
    tenant_only = _create(ctx, lam, ctx.unique_name("sim2real-behav-tsnap-t-"), role_arn,
                          TenancyConfig=_PER_TENANT)
    assert isinstance(tenant_only, dict), f"PER_TENANT alone was refused: {tenant_only!r}"
    assert tenant_only.get("TenancyConfig") == _PER_TENANT, (
        f"PER_TENANT alone reports TenancyConfig {tenant_only.get('TenancyConfig')!r}"
    )

    both = ctx.unique_name("sim2real-behav-tsnap-b-")
    refused = _create(ctx, lam, both, role_arn, SnapStart=_SNAPSTART, TenancyConfig=_PER_TENANT)
    assert isinstance(refused, ClientError), (
        f"SnapStart with PER_TENANT was accepted: {refused.get('FunctionArn') and 'a function'!r}"
    )
    err = refused.response["Error"]
    assert (err["Code"], err.get("Message")) == (
        "InvalidParameterValueException",
        "SnapStart is not supported for functions enabled with tenancy configuration.",
    ), f"SnapStart with PER_TENANT was refused with {err['Code']!r}: {err.get('Message')!r}"

    try:
        ghost = lam.get_function(FunctionName=both)
    except ClientError as exc:
        missing = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"the refused function exists: {ghost['Configuration']['State']!r}")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{both}"
    assert missing == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"GetFunction on the refused name answered {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
