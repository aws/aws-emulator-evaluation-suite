"""permission-set-policy-and-status-operations-rejected-on-account-instance."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "permission-set-policy-and-status-operations-rejected-on-account-instance"
GROUP = "validation-rejected"
SERVICES = ["sso-admin"]

_INSTANCE_ARN = re.compile(r"arn:aws(?:-[a-z]{1,5}){0,3}:sso:::instance/((?:sso)?ins-[a-zA-Z0-9-.]{16})")

_ACCOUNT_INSTANCE = "This operation is not supported for account instances of IAM Identity Center."


def _listed_instance_arns(sso) -> set:
    arns, token = set(), None
    while True:
        page = sso.list_instances(**({"NextToken": token} if token else {}))
        arns.update(i["InstanceArn"] for i in page.get("Instances", []))
        token = page.get("NextToken")
        if not token:
            return arns


def _drop_instance(sso, arn: str) -> None:
    """Delete the instance, then wait until the account no longer lists it."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    pause = 1.0
    for _ in range(10):
        if arn not in _listed_instance_arns(sso):
            return
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("the deleted Identity Center instance is still listed after the delete")


def _fresh_instance(ctx, sso, label: str) -> str:
    """A new account instance owned by this check, ACTIVE, removed when the check ends."""
    name = ctx.unique_name(f"sim2real-{label}-")
    pause = 2.0
    for attempt in range(10):
        try:
            arn = sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["InstanceArn"]
            break
        except ClientError as exc:
            # A previous instance's service-linked role may still be deleting; the create is refused.
            left = ctx.time_left()
            out_of_time = left is not None and left < pause + 150.0
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9 or out_of_time:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    ctx.on_cleanup(lambda a=arn: _drop_instance(sso, a))
    assert _INSTANCE_ARN.fullmatch(arn), f"CreateInstance returned an InstanceArn off its pattern ({len(arn)} characters)"
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 90.0)))
    status = None
    while time.monotonic() < deadline:
        status = sso.describe_instance(InstanceArn=arn)["Status"]
        if status == "ACTIVE":
            return arn
        assert status == "CREATE_IN_PROGRESS", f"new instance reached status {status!r}"
        time.sleep(2)
    raise AssertionError(f"new instance never became ACTIVE; last status {status!r}")


def _app_arns(sso, instance_arn: str) -> set:
    arns, token = set(), None
    while True:
        page = sso.list_applications(InstanceArn=instance_arn, **({"NextToken": token} if token else {}))
        arns.update(a["ApplicationArn"] for a in page.get("Applications", []))
        token = page.get("NextToken")
        if not token:
            return arns


def _drop_application(sso, arn: str) -> None:
    try:
        sso.delete_application(ApplicationArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """An account instance refuses permission-set policy, describe and update operations and the
    account-assignment status lists with ValidationException, while it serves its empty trusted
    token issuer list and lists back an application created on it."""
    sso = ctx.client("sso-admin", config=Config(parameter_validation=False))
    instance_arn = _fresh_instance(ctx, sso, "psops")
    instance_id = _INSTANCE_ARN.fullmatch(instance_arn).group(1)
    ps = {"InstanceArn": instance_arn, "PermissionSetArn": f"arn:aws:sso:::permissionSet/{instance_id}/ps-{'cd34' * 4}"}
    # An AWS managed policy ARN that names no policy: the restriction is decided before the name.
    managed = {"ManagedPolicyArn": f"arn:aws:iam::aws:policy/{ctx.unique_name('sim2real-absent-')}"}
    reference = {"CustomerManagedPolicyReference": {"Name": ctx.unique_name("sim2real-ref-"), "Path": "/"}}

    served = sso.list_trusted_token_issuers(InstanceArn=instance_arn)
    assert served.get("TrustedTokenIssuers") == [], f"a new instance listed issuers: {served.get('TrustedTokenIssuers')!r}"
    # The application API is served on the same instance: an application created there lists back.
    app_arn = sso.create_application(
        InstanceArn=instance_arn, ApplicationProviderArn="arn:aws:sso::aws:applicationProvider/custom",
        Name=ctx.unique_name("sim2real-psapp-"), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ApplicationArn"]
    ctx.on_cleanup(lambda a=app_arn: _drop_application(sso, a))
    app_shape = re.compile(
        rf"arn:aws(?:-[a-z]{{1,5}}){{0,3}}:sso::{ctx.account}:application/{re.escape(instance_id)}/apl-[a-zA-Z0-9]{{16}}"
    )
    assert app_shape.fullmatch(app_arn), f"ApplicationArn is not this account's application under the instance ({len(app_arn)} characters)"
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90.0)))
    while app_arn not in _app_arns(sso, instance_arn):
        assert time.monotonic() < deadline, "the application created on the instance never listed"
        time.sleep(2)

    calls = {
        "DescribePermissionSet": lambda: sso.describe_permission_set(**ps),
        "UpdatePermissionSet": lambda: sso.update_permission_set(**ps, Description="sim2real update"),
        "AttachManagedPolicyToPermissionSet": lambda: sso.attach_managed_policy_to_permission_set(**ps, **managed),
        "DetachManagedPolicyFromPermissionSet": lambda: sso.detach_managed_policy_from_permission_set(**ps, **managed),
        "ListManagedPoliciesInPermissionSet": lambda: sso.list_managed_policies_in_permission_set(**ps),
        "AttachCustomerManagedPolicyReferenceToPermissionSet":
            lambda: sso.attach_customer_managed_policy_reference_to_permission_set(**ps, **reference),
        "DetachCustomerManagedPolicyReferenceFromPermissionSet":
            lambda: sso.detach_customer_managed_policy_reference_from_permission_set(**ps, **reference),
        "ListCustomerManagedPolicyReferencesInPermissionSet":
            lambda: sso.list_customer_managed_policy_references_in_permission_set(**ps),
        "DeleteInlinePolicyFromPermissionSet": lambda: sso.delete_inline_policy_from_permission_set(**ps),
        "ListAccountAssignmentCreationStatus":
            lambda: sso.list_account_assignment_creation_status(InstanceArn=instance_arn),
        "ListAccountAssignmentDeletionStatus":
            lambda: sso.list_account_assignment_deletion_status(InstanceArn=instance_arn),
    }
    answers = {op: _refusal(fn) for op, fn in calls.items()}
    wrong = {op: got for op, got in answers.items() if got != ("ValidationException", _ACCOUNT_INSTANCE)}
    assert not wrong, f"operations not refused with the account-instance restriction: {wrong!r}"

    described = sso.describe_instance(InstanceArn=instance_arn)
    assert described["Status"] == "ACTIVE", f"instance status after the refusals: {described['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
