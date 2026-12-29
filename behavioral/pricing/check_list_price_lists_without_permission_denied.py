"""list-price-lists-without-permission-denied."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-price-lists-without-permission-denied"
GROUP = "authorization"
SERVICES = ["pricing"]

# The Price List Query API is served from a few Regions only; us-east-1 is one of them.
_QUERY_REGION = "us-east-1"
_POLICY = "sim2real-pricing-reader"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _policy(*actions: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": list(actions), "Resource": "*"}],
    })


def _until_allowed(fn, what: str, denied: str, attempts: int = 10):
    """``fn()`` once a new grant has propagated: ``denied`` is retried with backoff, bounded."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != denied:
                raise
            if attempt == attempts - 1:
                raise AssertionError(f"{what} still denied after {attempts} attempts") from exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be denied but answered {answer!r}")


@tags("axis:rejection", "cap:c5", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A principal whose policy omits pricing:ListPriceLists is refused ListPriceLists with
    AccessDeniedException while its granted DescribeServices works, and is served once granted.

    Reference: https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/billing-example-policies.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    role_name = ctx.unique_name("sim2real-pricing-")[:64]
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert role["RoleName"] == role_name, f"created role named {role['RoleName']!r}"

    iam.put_role_policy(
        RoleName=role_name, PolicyName=_POLICY, PolicyDocument=_policy("pricing:DescribeServices")
    )
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName=_POLICY), "NoSuchEntity"
    ))

    session = _until_allowed(
        lambda: sts.assume_role(RoleArn=role["Arn"], RoleSessionName="pricing-reader"),
        "assuming the new role",
        "AccessDenied",
    )
    caller = session["AssumedRoleUser"]["Arn"]
    assert caller.endswith(f":assumed-role/{role_name}/pricing-reader"), (
        f"assumed-role ARN has an unexpected shape: {caller!r}"
    )
    creds = session["Credentials"]
    pricing = ctx.client(
        "pricing",
        region=_QUERY_REGION,
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )

    granted = _until_allowed(
        lambda: pricing.describe_services(ServiceCode="AmazonEC2"), "the granted DescribeServices",
        "AccessDeniedException",
    )
    assert [s["ServiceCode"] for s in granted["Services"]] == ["AmazonEC2"], (
        f"DescribeServices as the role returned {granted['Services']!r}"
    )

    query = {
        "ServiceCode": "AmazonEC2",
        "CurrencyCode": "USD",
        "EffectiveDate": datetime.now(timezone.utc),
        "RegionCode": "us-east-1",
    }
    code, message = _refusal(lambda: pricing.list_price_lists(**query))
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: pricing:ListPriceLists because no "
        "identity-based policy allows the pricing:ListPriceLists action",
    ), f"ListPriceLists without the permission gave {(code, message)!r}"

    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=_POLICY,
        PolicyDocument=_policy("pricing:DescribeServices", "pricing:ListPriceLists"),
    )
    served = _until_allowed(lambda: pricing.list_price_lists(**query), "the granted ListPriceLists",
                            "AccessDeniedException")
    regions = [p["RegionCode"] for p in served["PriceLists"]]
    assert regions == ["us-east-1"], f"ListPriceLists once granted returned regions {regions!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
