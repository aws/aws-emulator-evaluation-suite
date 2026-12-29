"""update-integration-role-with-mismatched-trust-rejected-until-trust-fixed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-integration-role-with-mismatched-trust-rejected-until-trust-fixed"
GROUP = "error-semantics"
SERVICES = ["continuum"]

ROLE_PATH = "/continuum/integrations/"
ROLE_NOT_ASSUMABLE = (
    "The supplied IAM role could not be assumed. Verify it uses the /continuum/integrations/ path, "
    "trusts the Continuum service principal, and requires the supplied external ID."
)
# IAM exposes no condition to poll for a new or changed trust policy taking effect.
_PROPAGATION_S = 90.0


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateIntegration onto a role whose trust policy requires a different external id is refused
    with AccessDeniedException and leaves the integration on its old role; once that role's trust
    requires the integration's external id, the identical update succeeds and a read shows the role.
    """
    continuum = ctx.client("continuum")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-probe-continuum-src-")
    # S3 refuses a LocationConstraint naming us-east-1.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))

    external_id = ctx.unique_name("sim2real-probe-ext-")
    role_a = ctx.unique_name("sim2real-probe-continuum-rolea-")
    role_b = ctx.unique_name("sim2real-probe-continuum-roleb-")
    arn_a = _create_role(ctx, iam, role_a, _trust(ctx.account, external_id), bucket)
    # The one broken thing: role B trusts the service only under another external id.
    arn_b = _create_role(ctx, iam, role_b, _trust(ctx.account, external_id + "-other"), bucket)

    created = _while_role_settles(
        ctx,
        lambda: continuum.create_integration(
            name=ctx.unique_name("sim2real-probe-continuum-int-"),
            providerConfiguration={
                "s3": {"bucket": bucket, "roleArn": arn_a, "externalId": external_id}
            },
            tags={"sim2real": CHECK},
        ),
    )
    integration_id = created["integrationId"]
    ctx.on_cleanup(lambda: _delete_integration(continuum, integration_id))
    assert re.fullmatch(r"[0-9a-f]{32}", integration_id), (
        f"CreateIntegration returned integrationId {integration_id!r}, not 32 hex characters"
    )
    expected_arn = f"arn:aws:continuum:{ctx.region}:{ctx.account}:integrations/{integration_id}"
    assert created["integrationArn"] == expected_arn, (
        f"CreateIntegration returned integrationArn {created['integrationArn']!r}"
    )

    before = continuum.get_integration(integrationId=integration_id)
    assert before["providerDetails"] == {"s3": {"bucket": bucket, "roleArn": arn_a}}, (
        f"a new integration reads providerDetails {before['providerDetails']!r}"
    )

    def update_to_b():
        return continuum.update_integration(
            integrationId=integration_id,
            providerConfiguration={"s3": {"roleArn": arn_b, "externalId": external_id}},
        )

    try:
        update_to_b()
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("UpdateIntegration onto a role trusting another external id succeeded")
    assert got == ("AccessDeniedException", ROLE_NOT_ASSUMABLE), (
        f"UpdateIntegration onto a role trusting another external id answered {got!r}"
    )

    refused = continuum.get_integration(integrationId=integration_id)
    assert refused["providerDetails"] == {"s3": {"bucket": bucket, "roleArn": arn_a}}, (
        f"after the refused update the integration reads providerDetails {refused['providerDetails']!r}"
    )
    assert refused["updatedAt"] == before["updatedAt"], (
        f"the refused update moved updatedAt from {before['updatedAt']!r} to {refused['updatedAt']!r}"
    )

    iam.update_assume_role_policy(RoleName=role_b, PolicyDocument=_trust(ctx.account, external_id))
    updated = _while_role_settles(ctx, update_to_b)
    assert updated["providerDetails"] == {"s3": {"bucket": bucket, "roleArn": arn_b}}, (
        f"the restored update answered providerDetails {updated['providerDetails']!r}"
    )

    after = continuum.get_integration(integrationId=integration_id)
    assert after["providerDetails"] == {"s3": {"bucket": bucket, "roleArn": arn_b}}, (
        f"after the restored update the integration reads providerDetails {after['providerDetails']!r}"
    )
    assert after["createdAt"] == before["createdAt"], (
        f"the update moved createdAt from {before['createdAt']!r} to {after['createdAt']!r}"
    )
    assert after["updatedAt"] > before["updatedAt"], (
        f"the update left updatedAt at {after['updatedAt']!r}, not after {before['updatedAt']!r}"
    )


def _trust(account: str, external_id: str) -> str:
    """A trust policy admitting the Continuum service principal under one external id."""
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "continuum.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": {
                        "StringEquals": {"sts:ExternalId": external_id, "aws:SourceAccount": account}
                    },
                }
            ],
        }
    )


def _create_role(ctx, iam, name: str, trust: str, bucket: str) -> str:
    """A role at the integration path that may read ``bucket``; its ARN, shape-checked."""
    arn = iam.create_role(
        RoleName=name,
        Path=ROLE_PATH,
        AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:iam::{ctx.account}:role{re.escape(ROLE_PATH)}{re.escape(name)}", arn
    ), f"CreateRole returned Arn {arn!r}"
    iam.put_role_policy(
        RoleName=name,
        PolicyName="read-source-bucket",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                        "Resource": f"arn:aws:s3:::{bucket}",
                    },
                    {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
                ],
            }
        ),
    )
    return arn


def _while_role_settles(ctx, call):
    """``call()``, re-sent while the role it names is not yet assumable (IAM propagation)."""
    deadline = time.monotonic() + _budget_s(ctx, _PROPAGATION_S)
    while True:
        try:
            return call()
        except ClientError as exc:
            error = exc.response["Error"]
            if (error["Code"], error.get("Message")) != ("AccessDeniedException", ROLE_NOT_ASSUMABLE):
                raise
            if time.monotonic() >= deadline:
                if _budget_spent(ctx):
                    raise TimeoutError("the run budget ended while the role was not assumable") from exc
                raise AssertionError(
                    f"the role was still not assumable after {_PROPAGATION_S:.0f} s: {error!r}"
                ) from exc
        time.sleep(2.0)


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx) -> bool:
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _delete_integration(continuum, integration_id: str) -> None:
    """Delete the integration; an already deleted one is fine."""
    try:
        continuum.delete_integration(integrationId=integration_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_role(iam, name: str) -> None:
    """Delete the role's inline policies, then the role; an already deleted one is fine."""
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _delete_bucket(s3, bucket: str) -> None:
    """Delete the empty source bucket; an already deleted one is fine."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
