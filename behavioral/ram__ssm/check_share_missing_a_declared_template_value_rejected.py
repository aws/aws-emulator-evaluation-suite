"""share-missing-a-declared-template-value-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "share-missing-a-declared-template-value-rejected"
GROUP = "parameterized-permissions"
SERVICES = ["ram", "ssm"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _live_shares(ram, name: str) -> list:
    """Resource shares this account owns under ``name`` that are not deleted."""
    found, token = [], None
    while True:
        kwargs = {"resourceOwner": "SELF", "name": name}
        if token:
            kwargs["nextToken"] = token
        page = ram.get_resource_shares(**kwargs)
        found += [s for s in page["resourceShares"] if s["status"] not in ("DELETED", "DELETING")]
        token = page.get("nextToken")
        if not token:
            return found


def _drop_share(ram, share_arn: str) -> None:
    """Delete the share and wait until RAM reports it DELETED, so its permission can go."""
    ram.delete_resource_share(resourceShareArn=share_arn)
    deadline = time.monotonic() + 60
    while True:
        shares = ram.get_resource_shares(resourceOwner="SELF", resourceShareArns=[share_arn])[
            "resourceShares"]
        if not shares or shares[0]["status"] == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the resource share never reached DELETED: {shares!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Sharing a Parameter Store parameter under a parameterized permission without a value for
    every declared parameter is refused and creates no share; the same share with all values works.

    Reference: https://docs.aws.amazon.com/ram/latest/userguide/parameterized-managed-permissions.html
    """
    ram, ssm = ctx.client("ram"), ctx.client("ssm")
    perm_name = ctx.unique_name("sim2real-xsvc-ppn-")
    share_name = ctx.unique_name("sim2real-xsvc-ppnshare-")
    param_name = "/" + ctx.unique_name("sim2real-xsvc-ppnparam-")
    tag = [{"key": "sim2real", "value": CHECK}]

    ssm.put_parameter(Name=param_name, Value="region-endpoint", Type="String", Tier="Advanced",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=param_name), "ParameterNotFound"))
    param_arn = ssm.get_parameter(Name=param_name)["Parameter"]["ARN"]

    perm_arn = ram.create_permission(
        name=perm_name, resourceType="ssm:Parameter", tags=tag,
        policyTemplate=json.dumps({
            "Effect": "Allow", "Action": ["ssm:GetParameter"],
            "Condition": {"StringEquals": {"aws:PrincipalTag/unit": "@{unit}",
                                           "aws:PrincipalTag/tier": "@{tier}"}}}),
        permissionTemplateParameters=[
            {"name": "unit", "type": "STRING", "description": "unit tag value allowed to read"},
            {"name": "tier", "type": "STRING", "description": "tier tag value allowed to read"},
        ],
    )["permission"]["arn"]
    ctx.on_cleanup(_teardown(lambda: ram.delete_permission(permissionArn=perm_arn),
                             "UnknownResourceException"))

    def share(values: list):
        return ram.create_resource_share(
            name=share_name, resourceArns=[param_arn], allowExternalPrincipals=False,
            permissionArns=[perm_arn], tags=tag,
            permissionTemplateParameters=[{"permissionArn": perm_arn,
                                           "permissionTemplateParameters": values}],
        )["resourceShare"]["resourceShareArn"]

    got = _refusal(lambda: share([{"name": "unit", "values": ["billing"]}]))
    want = ("InvalidParameterException",
            f"The specified managed permission template parameter names do not match for {perm_arn}")
    assert got == want, (
        f"a share omitting the declared 'tier' value was refused with code {got[0]!r}, "
        f"message match {got[1] == want[1]}"
    )
    left = _live_shares(ram, share_name)
    assert left == [], f"the refused request still left {len(left)} share(s) named for the check"

    share_arn = share([{"name": "unit", "values": ["billing"]}, {"name": "tier", "values": ["gold"]}])
    ctx.on_cleanup(_teardown(lambda: _drop_share(ram, share_arn), "UnknownResourceException"))
    deadline = time.monotonic() + 90
    while True:
        listed = ram.list_resources(resourceOwner="SELF", resourceShareArns=[share_arn])["resources"]
        if listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the share with every value never listed the check's parameter")
        time.sleep(2)
    assert [r["arn"] for r in listed] == [param_arn], (
        f"the share with every value lists {len(listed)} resource(s), not only the check's parameter"
    )
    live = [s["resourceShareArn"] for s in _live_shares(ram, share_name)]
    assert live == [share_arn], f"{len(live)} live share(s) carry the name, expected exactly one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
