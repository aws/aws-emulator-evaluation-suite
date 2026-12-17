"""send-bulk-email-click-tracking-enable-override-denied-by-condition-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-email-click-tracking-enable-override-denied-by-condition-key"
GROUP = "sending-authorization"
SERVICES = ["sesv2"]

_ZONE_TAG = "sim2real-infra-dns-baseline"
_RECIPIENTS = ("success+first@simulator.amazonses.com", "success+second@simulator.amazonses.com")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _verified_domain(route53, sesv2) -> str:
    """The apex of a public zone carrying the baseline tag that SES reports verified for sending."""
    apexes = []
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].split("/")[-1]
            keys = {
                t["Key"]
                for t in route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)[
                    "ResourceTagSet"
                ]["Tags"]
            }
            if _ZONE_TAG in keys:
                apexes.append(zone["Name"].rstrip("."))
    for apex in sorted(apexes):
        if sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]:
            return apex
    raise AssertionError(
        f"no SES-verified domain behind a public zone tagged {_ZONE_TAG}; zones seen: {apexes!r}"
    )


def _sender_role(ctx, iam, name: str) -> str:
    """A role this account may assume that sends bulk mail and may apply any tracking override
    except one that turns click tracking on."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Send",
                "Effect": "Allow",
                "Action": "ses:SendBulkEmail",
                "Resource": f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/*",
            },
            {
                "Sid": "Overrides",
                "Effect": "Allow",
                "Action": "ses:ApplyTrackingConfigurationOverrides",
                "Resource": "*",
            },
            {
                "Sid": "NoClickTrackingOn",
                "Effect": "Deny",
                "Action": "ses:ApplyTrackingConfigurationOverrides",
                "Resource": "*",
                "Condition": {"StringEquals": {"ses:ClickTrackingEnabled": "ENABLED"}},
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(policy))
    return arn


def _delete_role(iam, name: str) -> None:
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _assume(ctx, role_arn: str) -> dict:
    """Session credentials for the new role, retried while its trust policy propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="bulk-sender")["Credentials"]
            return {
                "aws_access_key_id": got["AccessKeyId"],
                "aws_secret_access_key": got["SecretAccessKey"],
                "aws_session_token": got["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _bulk(sesv2, sender: str, overrides: dict | None) -> dict:
    request = {
        "FromEmailAddress": sender,
        "DefaultContent": {
            "Template": {
                "TemplateContent": {
                    "Subject": "Notice for {{who}}",
                    "Text": "Hello {{who}}, see https://example.com/notice",
                    "Html": '<p>Hello {{who}}, see <a href="https://example.com/notice">the notice</a></p>',
                },
                "TemplateData": json.dumps({"who": "reader"}),
            }
        },
        "BulkEmailEntries": [{"Destination": {"ToAddresses": [r]}} for r in _RECIPIENTS],
    }
    if overrides is not None:
        request["ConfigurationOverrides"] = {"Tracking": overrides}
    return sesv2.send_bulk_email(**request)


def _all_sent(answer: dict, label: str) -> None:
    results = answer["BulkEmailEntryResults"]
    assert len(results) == len(_RECIPIENTS), (
        f"{label}: {len(results)} entry results for {len(_RECIPIENTS)} entries: {results!r}"
    )
    for result in results:
        assert result["Status"] == "SUCCESS" and result.get("MessageId"), (
            f"{label}: an entry was not accepted: {result!r}"
        )


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A tracking override is authorized as ses:ApplyTrackingConfigurationOverrides for the whole
    bulk request: a Deny on ses:ClickTrackingEnabled=ENABLED refuses that request outright, while
    the same entries send with no override, click tracking DISABLED, or only open tracking set.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/configuration-overrides.html
    """
    iam = ctx.client("iam")
    sesv2 = ctx.client("sesv2")
    domain = _verified_domain(ctx.client("route53"), sesv2)
    sender = f"{ctx.unique_name('sim2real-ovr-').lower()}@{domain}"

    role_name = ctx.unique_name("sim2real-ovr-")
    role_arn = _sender_role(ctx, iam, role_name)
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN of an unexpected form: {role_arn!r}"
    )
    creds = _assume(ctx, role_arn)
    as_role = ctx.client("sesv2", creds=creds)
    caller = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(role_name)}/bulk-sender", caller
    ), f"the assumed session reads as an unexpected principal: {caller!r}"

    # The inline policy can lag the role: retry the plain send while it reads AccessDenied.
    for attempt in range(10):
        try:
            plain = _bulk(as_role, sender, None)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    _all_sent(plain, "no override")

    _all_sent(_bulk(as_role, sender, {"ClickTrackingEnabled": "DISABLED"}), "click tracking DISABLED")

    refused = _refusal(lambda: _bulk(as_role, sender, {"ClickTrackingEnabled": "ENABLED"}))
    expected = (
        "AccessDeniedException",
        f"User '{caller}' is not authorized to perform 'ses:ApplyTrackingConfigurationOverrides'",
    )
    assert refused == expected, f"click tracking ENABLED answered {refused!r}, expected {expected!r}"

    # A request that does not supply ses:ClickTrackingEnabled is not matched by the Deny.
    _all_sent(_bulk(as_role, sender, {"OpenTrackingEnabled": "ENABLED"}), "open tracking only")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
