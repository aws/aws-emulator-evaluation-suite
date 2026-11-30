"""ssm-describe-parameters-in-a-not-opted-in-region-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ssm-describe-parameters-in-a-not-opted-in-region-rejected"
GROUP = "parameter-inventory-region-sweep"
SERVICES = ["ec2", "ssm"]


def _described(ssm, path: str) -> list:
    flt = [{"Key": "Name", "Option": "Equals", "Values": [path]}]
    pages = ssm.get_paginator("describe_parameters").paginate(ParameterFilters=flt)
    return [(p["Name"], p["Type"]) for page in pages for p in page["Parameters"]]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeParameters in a Region the account has not opted in to is refused with
    UnrecognizedClientException, while the account's Region describes the check's parameter.
    """
    listing = ctx.client("ec2").describe_regions(
        AllRegions=True, Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}])
    unopened = sorted(r["RegionName"] for r in listing["Regions"] if r["RegionName"] != ctx.region)
    assert unopened, f"no not-opted-in Region other than {ctx.region!r} to address"
    region = unopened[1 % len(unopened)]

    ssm = ctx.client("ssm")
    path = "/sim2real/" + ctx.unique_name("ssm-optin-")
    version = ssm.put_parameter(Name=path, Value="opt-in control", Type="String",
                                Tags=[{"Key": "sim2real", "Value": "ssm-optin"}])["Version"]

    def _unset(p=path):
        try:
            ssm.delete_parameter(Name=p)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise

    ctx.on_cleanup(_unset)
    assert version == 1, f"PutParameter of a new name returned version {version!r}"
    assert _described(ssm, path) == [(path, "String")], f"{ctx.region} describes {_described(ssm, path)!r}"

    try:
        body = ctx.client("ssm", region=region).describe_parameters(
            ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [path]}])
    except ClientError as exc:
        error = exc.response["Error"]
    else:
        raise AssertionError(f"DescribeParameters in the not-opted-in Region {region!r} answered {body!r}")
    assert error["Code"] == "UnrecognizedClientException", f"{region!r} refused with {error['Code']!r}"
    assert error["Message"] == "The security token included in the request is invalid.", (
        f"the refusal message was {error['Message']!r}")

    value = ssm.get_parameter(Name=path)["Parameter"]["Value"]
    assert value == "opt-in control", f"GetParameter in {ctx.region} after the refusal returned {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
