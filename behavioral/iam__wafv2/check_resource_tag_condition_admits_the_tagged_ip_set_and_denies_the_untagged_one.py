"""resource-tag-condition-admits-the-tagged-ip-set-and-denies-the-untagged-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-tag-condition-admits-the-tagged-ip-set-and-denies-the-untagged-one"
GROUP = "identity-policy"
SERVICES = ["iam", "wafv2"]

_SCOPE = "REGIONAL"
# A new role or grant is refused, or its session token unrecognised, until it propagates.
_PROPAGATING = ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException")
_SESSION = "tier-reader"
_TIER_KEY = "access-tier"
_TIER_VALUE = "reader"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until_allowed(fn, what: str):
    """Call ``fn`` until IAM admits it: a role, grant or tag change takes a moment to apply."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING:
                raise
            if attempt == 9:
                raise AssertionError(f"{what} was still refused: {exc}") from exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} never ran")


def _make_set(ctx, waf, label: str, extra_tags: list[dict]) -> tuple[str, str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-waf-abac-{label}-")
    summary = waf.create_ip_set(
        Name=name, Scope=_SCOPE, IPAddressVersion="IPV4", Addresses=["192.0.2.16/28"],
        Tags=[{"Key": "sim2real", "Value": CHECK}, *extra_tags],
    )["Summary"]
    set_id = summary["Id"]

    def _delete() -> None:
        token = waf.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)["LockToken"]
        waf.delete_ip_set(Name=name, Scope=_SCOPE, Id=set_id, LockToken=token)

    ctx.on_cleanup(_teardown(_delete, "WAFNonexistentItemException"))
    return name, set_id, summary["ARN"]


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetIPSet allowed only under an aws:ResourceTag condition admits the IP set carrying the
    tag, refuses the one without it, and admits that one too once it is tagged.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/security_iam_service-with-iam.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_tags.html
    """
    waf = ctx.client("wafv2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    tier = [{"Key": _TIER_KEY, "Value": _TIER_VALUE}]
    tagged_name, tagged_id, tagged_arn = _make_set(ctx, waf, "tagged", tier)
    plain_name, plain_id, plain_arn = _make_set(ctx, waf, "plain", [])

    role = ctx.unique_name("sim2real-xsvc-waf-abac-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "wafv2:GetIPSet",
            "Resource": f"arn:aws:wafv2:{ctx.region}:{ctx.account}:regional/ipset/*/*",
            "Condition": {"StringEquals": {f"aws:ResourceTag/{_TIER_KEY}": _TIER_VALUE}},
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-tier-ip-sets",
                        PolicyDocument=json.dumps(grant))

    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        "AssumeRole on the new role",
    )
    as_role = ctx.client("wafv2", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"

    # Positive control: the set carrying the tag is readable under the conditional grant.
    seen = _until_allowed(
        lambda: as_role.get_ip_set(Name=tagged_name, Scope=_SCOPE, Id=tagged_id),
        "GetIPSet on the tagged set",
    )["IPSet"]
    assert seen["ARN"] == tagged_arn, "the conditional grant returned a different IP set's ARN"

    code, message = _refusal(
        lambda: as_role.get_ip_set(Name=plain_name, Scope=_SCOPE, Id=plain_id)
    )
    masked = message.replace(caller, "<caller>").replace(plain_arn, "<ip-set-arn>")
    assert (code, masked) == (
        "AccessDeniedException",
        "User: <caller> is not authorized to perform: wafv2:GetIPSet on resource: "
        "<ip-set-arn> because no identity-based policy allows the wafv2:GetIPSet action",
    ), f"the untagged set was refused as {code!r}: {masked!r}"

    waf.tag_resource(ResourceARN=plain_arn, Tags=tier)
    listed = waf.list_tags_for_resource(ResourceARN=plain_arn)["TagInfoForResource"]["TagList"]
    assert {"Key": _TIER_KEY, "Value": _TIER_VALUE} in listed, (
        f"TagResource did not add the tier tag; the set lists {listed!r}"
    )

    now = _until_allowed(
        lambda: as_role.get_ip_set(Name=plain_name, Scope=_SCOPE, Id=plain_id),
        "GetIPSet on the newly tagged set",
    )["IPSet"]
    assert now["ARN"] == plain_arn and now["Addresses"] == ["192.0.2.16/28"], (
        f"the newly tagged set read back as addresses {now.get('Addresses')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
