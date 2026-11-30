"""secretsmanager-list-secrets-in-a-not-opted-in-region-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secretsmanager-list-secrets-in-a-not-opted-in-region-rejected"
GROUP = "secret-inventory-region-sweep"
SERVICES = ["ec2", "secretsmanager"]

_EXPECTED_CODE = "UnrecognizedClientException"
_EXPECTED_TEXT = "The security token included in the request is invalid."


def _secret_arns(sm, name: str) -> list:
    pages = sm.get_paginator("list_secrets").paginate(Filters=[{"Key": "name", "Values": [name]}])
    return [s["ARN"] for page in pages for s in page["SecretList"] if s["Name"] == name]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListSecrets in a Region the account has not opted in to is refused with
    UnrecognizedClientException, while the account's Region lists the secret the check created.
    """
    off = ctx.client("ec2").describe_regions(
        AllRegions=True, Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}])["Regions"]
    off_names = sorted(r["RegionName"] for r in off)
    assert off_names and ctx.region not in off_names, (
        f"expected not-opted-in Regions excluding {ctx.region!r}, got {off_names!r}")

    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-sm-optin-")
    arn = sm.create_secret(Name=name, SecretString="control",
                           Tags=[{"Key": "sim2real", "Value": name}])["ARN"]

    def _purge(a=arn):
        try:
            sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_purge)
    assert arn.startswith(f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:{name}-"), (
        f"CreateSecret returned an ARN of an unexpected shape for {name!r}")

    # ListSecrets reads an index that trails CreateSecret: poll until the secret is listed.
    found, deadline = _secret_arns(sm, name), time.monotonic() + 90
    while found != [arn] and time.monotonic() < deadline:
        time.sleep(2)
        found = _secret_arns(sm, name)
    assert found == [arn], f"ListSecrets(name filter) in {ctx.region} listed {len(found)} matching secrets"

    for region in off_names[:2]:
        try:
            page = ctx.client("secretsmanager", region=region).list_secrets()
        except ClientError as exc:
            seen = exc.response["Error"]
        else:
            raise AssertionError(f"ListSecrets in the not-opted-in Region {region!r} answered {page!r}")
        assert seen["Code"] == _EXPECTED_CODE, f"ListSecrets in {region!r} raised {seen['Code']!r}"
        assert seen["Message"] == _EXPECTED_TEXT, f"ListSecrets in {region!r} said {seen['Message']!r}"

    assert sm.get_secret_value(SecretId=arn)["SecretString"] == "control", "the secret's value changed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
