"""list-resource-policies-unissued-next-token-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resource-policies-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["secretsmanager"]

_FORGED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXBhZ2UtdG9rZW4="
_REFUSAL = ("InvalidNextTokenException", "The pagination token is no longer valid.")


def _cleanup_secret(sm, arn):
    """ForceDelete the secret, tolerating only ResourceNotFoundException."""

    def undo() -> None:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _names(page):
    return [p["PolicyName"] for p in page["ResourcePolicies"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListResourcePolicies refuses a NextToken it never issued with InvalidNextTokenException,
    while the same secret still lists its default policy without the token.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListResourcePolicies.html
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-smrp-token-")
    arn = sm.create_secret(
        Name=name, SecretString="forged-token-target",
        Tags=[{"Key": "sim2real", "Value": name}],
    )["ARN"]
    ctx.on_cleanup(_cleanup_secret(sm, arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        rf"{re.escape(name)}-[A-Za-z0-9]{{6}}",
        arn,
    ), ("CreateSecret answered an ARN not shaped "
        "arn:<partition>:secretsmanager:<region>:<account>:secret:<name>-<6 alphanumerics>")
    sm.put_resource_policy(SecretId=arn, ResourcePolicy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{arn.split(':')[1]}:iam::{ctx.account}:root"},
            "Action": "secretsmanager:DescribeSecret",
            "Resource": "*",
        }],
    }))

    # Positive control: the same request without the token lists the attached policy.
    deadline = time.monotonic() + 60
    while True:
        listed = _names(sm.list_resource_policies(SecretId=arn, MaxResults=1))
        if listed == ["default"]:
            break
        assert time.monotonic() < deadline, f"the control list settled on {listed!r}"
        time.sleep(2)

    got = _refusal(lambda: sm.list_resource_policies(
        SecretId=arn, MaxResults=1, NextToken=_FORGED_TOKEN))
    assert got == _REFUSAL, f"an unissued NextToken was answered {got!r}, expected {_REFUSAL!r}"

    again = _names(sm.list_resource_policies(SecretId=arn, MaxResults=1))
    assert again == ["default"], f"after the refused page the secret lists {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
