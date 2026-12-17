"""create-service-linked-role-for-vpcorigin-cloudfront-with-a-custom-suffix-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-service-linked-role-for-vpcorigin-cloudfront-with-a-custom-suffix-rejected"
GROUP = "service-linked-roles"
SERVICES = ["iam"]

_SERVICE = "vpcorigin.cloudfront.amazonaws.com"
# A service that documents custom suffixes, so the suffix itself is shown to be well formed.
_SUFFIX_SERVICE = "autoscaling.amazonaws.com"


def _refusal(fn, undo):
    """(Code, Message) of the ClientError ``fn`` raises; a success is undone, then raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    undo(result)
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_linked_role(iam, name):
    """DeleteServiceLinkedRole, then poll until GetRole no longer finds it; a FAILED task raises."""
    try:
        task = iam.delete_service_linked_role(RoleName=name)["DeletionTaskId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    delay, deadline = 1.0, time.monotonic() + 50  # inside the suite's 60 s cleanup budget
    while True:
        try:
            iam.get_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return
            raise
        try:
            status = iam.get_service_linked_role_deletion_status(DeletionTaskId=task)["Status"]
        except ClientError as exc:
            # The task id becomes readable a moment after DeleteServiceLinkedRole returns it.
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
            status = "UNREADABLE"
        if status == "FAILED" or time.monotonic() > deadline:
            raise RuntimeError(f"deleting service-linked role {name!r} ended {status!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A custom suffix for vpcorigin.cloudfront.amazonaws.com, which takes none, is refused
    InvalidInput and creates no role, while autoscaling takes the same suffix."""
    iam = ctx.client("iam")
    suffix = ctx.unique_name("s")[-12:]

    control = iam.create_service_linked_role(
        AWSServiceName=_SUFFIX_SERVICE, CustomSuffix=suffix
    )["Role"]
    ctx.on_cleanup(lambda name=control["RoleName"]: _delete_linked_role(iam, name))
    assert control["Path"] == f"/aws-service-role/{_SUFFIX_SERVICE}/", (
        f"the control role sits at {control['Path']!r}"
    )
    assert control["RoleName"].endswith(f"_{suffix}"), (
        f"the control role {control['RoleName']!r} does not end with the suffix _{suffix}"
    )

    code, message = _refusal(
        lambda: iam.create_service_linked_role(AWSServiceName=_SERVICE, CustomSuffix=suffix),
        lambda r: ctx.on_cleanup(lambda: _delete_linked_role(iam, r["Role"]["RoleName"])),
    )
    want = f"Custom suffix is not allowed for {_SERVICE}"
    assert (code, message) == ("InvalidInput", want), (
        f"a custom suffix for {_SERVICE} was refused {code!r} {message!r}, expected "
        f"InvalidInput {want!r}"
    )
    # The refused call left no role of the service carrying the suffix.
    pages = iam.get_paginator("list_roles").paginate(PathPrefix=f"/aws-service-role/{_SERVICE}/")
    named = [r["RoleName"] for page in pages for r in page["Roles"]
             if r["RoleName"].endswith(f"_{suffix}")]
    assert named == [], f"the refused call still created {named!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
