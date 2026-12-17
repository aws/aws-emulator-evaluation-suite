"""list-resource-policies-names-resolve-through-get-resource-policy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resource-policies-names-resolve-through-get-resource-policy"
GROUP = "resource-policy"
SERVICES = ["secretsmanager"]


def _drop_secret(sm, arn):
    """Force-delete the secret; a secret already gone is the only acceptable failure."""

    def undo() -> None:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _policy_names(sm, secret_id):
    """Every PolicyName ListResourcePolicies reports for ``secret_id``, across all pages."""
    names, token = [], None
    for _ in range(10):
        kw = {"SecretId": secret_id}
        if token:
            kw["NextToken"] = token
        page = sm.list_resource_policies(**kw)
        names.extend(p["PolicyName"] for p in page["ResourcePolicies"])
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError(f"ListResourcePolicies still paging after 10 pages: {names!r}")


def _settle(read, want, budget_s=60.0):
    """Poll ``read()`` every 2 s until it equals ``want``; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"read settled on {got!r}, expected {want!r}, after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each name ListResourcePolicies lists opens the same document through GetResourcePolicy,
    an unnamed GetResourcePolicy answers with the first listed name, and deleting it empties both.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListResourcePolicies.html
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-smrp-names-")
    arn = sm.create_secret(
        Name=name, SecretString="resource-policy-listing",
        Tags=[{"Key": "sim2real", "Value": name}],
    )["ARN"]
    ctx.on_cleanup(_drop_secret(sm, arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        rf"{re.escape(name)}-[A-Za-z0-9]{{6}}",
        arn,
    ), ("CreateSecret answered an ARN not shaped "
        "arn:<partition>:secretsmanager:<region>:<account>:secret:<name>-<6 alphanumerics>")

    statement = {
        "Sid": "SameAccountDescribe",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{arn.split(':')[1]}:iam::{ctx.account}:root"},
        "Action": "secretsmanager:DescribeSecret",
        "Resource": "*",
    }
    put = sm.put_resource_policy(
        SecretId=arn,
        ResourcePolicy=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    assert (put["ARN"], put["Name"], put["PolicyName"]) == (arn, name, "default"), (
        f"PutResourcePolicy without a PolicyName answered {put['PolicyName']!r} for "
        f"{'the same secret' if put['ARN'] == arn else 'another ARN'}, expected 'default'"
    )

    listed = _settle(lambda: _policy_names(sm, arn), ["default"])
    by_name = _policy_names(sm, name)
    assert by_name == listed, f"listing by secret name gave {by_name!r}, by ARN {listed!r}"

    for policy_name in listed:
        got = sm.get_resource_policy(SecretId=arn, PolicyName=policy_name)
        assert (got["ARN"], got["Name"], got["PolicyName"]) == (arn, name, policy_name), (
            f"GetResourcePolicy({policy_name!r}) named policy {got.get('PolicyName')!r}"
        )
        served = json.loads(got["ResourcePolicy"])["Statement"]
        assert served == [statement], f"policy {policy_name!r} serves {served!r}, put {[statement]!r}"

    unnamed = sm.get_resource_policy(SecretId=arn)
    assert unnamed["PolicyName"] == listed[0], (
        f"an unnamed GetResourcePolicy answered {unnamed.get('PolicyName')!r}, "
        f"the first listed name is {listed[0]!r}"
    )

    dropped = sm.delete_resource_policy(SecretId=arn)
    assert dropped["PolicyName"] == "default", f"DeleteResourcePolicy answered {dropped!r}"
    _settle(lambda: _policy_names(sm, arn), [])
    after = sm.get_resource_policy(SecretId=arn)
    assert "ResourcePolicy" not in after, (
        f"GetResourcePolicy still serves a document after the delete: {after.get('ResourcePolicy')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
