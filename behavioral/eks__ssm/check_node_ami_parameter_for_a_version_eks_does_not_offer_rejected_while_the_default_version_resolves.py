"""node-ami-parameter-for-a-version-eks-does-not-offer-rejected-while-the-default-version-resolves."""
from __future__ import annotations

# Reads AWS-owned public data only; nothing is created.

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "node-ami-parameter-for-a-version-eks-does-not-offer-rejected-while-the-default-version-resolves"
GROUP = "parameter-store"
SERVICES = ["eks", "ssm"]

_FIELDS = {"Name", "Type", "Value", "Version", "LastModifiedDate", "ARN", "DataType"}
_IMAGE = re.compile(r"ami-[0-9a-f]{17}")
#: A Kubernetes version no EKS release ever offered; the check confirms that against EKS itself.
_NEVER_OFFERED = "1.0"


def _node_ami(version: str) -> str:
    """The AWS-owned AL2023 x86_64 node image parameter for one Kubernetes version."""
    return f"/aws/service/eks/optimized-ami/{version}/amazon-linux-2023/x86_64/standard/recommended/image_id"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {got!r}")


def _offered_versions(eks) -> list[dict]:
    rows, token = [], None
    while True:
        kwargs = {"includeAll": True, **({"nextToken": token} if token else {})}
        page = eks.describe_cluster_versions(**kwargs)
        rows.extend(page.get("clusterVersions", []))
        token = page.get("nextToken")
        if not token:
            return rows


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetParameter refuses the node AMI parameter of a Kubernetes version EKS never offered, while
    GetParameters serves EKS's default version in full and lists the other name as invalid.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/retrieve-ami-id.html
    """
    eks, ssm = ctx.client("eks"), ctx.client("ssm")

    offered = _offered_versions(eks)
    defaults = [v["clusterVersion"] for v in offered if v.get("defaultVersion")]
    assert len(defaults) == 1, f"DescribeClusterVersions named {defaults!r} as the default version"
    default = defaults[0]
    listed = {v["clusterVersion"] for v in offered}
    assert _NEVER_OFFERED not in listed, f"EKS lists {_NEVER_OFFERED!r} among {sorted(listed)!r}"

    good, bad = _node_ami(default), _node_ami(_NEVER_OFFERED)

    got = _refusal(lambda: ssm.get_parameter(Name=bad))
    assert got == ("ParameterNotFound", ""), f"GetParameter {bad} answered {got!r}"

    resp = ssm.get_parameters(Names=[bad, good])
    assert resp.get("InvalidParameters") == [bad], (
        f"InvalidParameters was {resp.get('InvalidParameters')!r}, expected only the unoffered name"
    )
    params = resp.get("Parameters") or []
    assert [p.get("Name") for p in params] == [good], (
        f"Parameters named {[p.get('Name') for p in params]!r}, expected only {good!r}"
    )
    param = params[0]
    assert set(param) == _FIELDS, f"the served entry carries fields {sorted(param)!r}"
    assert (param["Type"], param["DataType"]) == ("String", "text"), (
        f"Type and DataType were {(param['Type'], param['DataType'])!r}"
    )
    assert _IMAGE.fullmatch(param["Value"]), f"{good} resolved to {param['Value']!r}, not an image id"
    assert param["Version"] >= 1, f"Version was {param['Version']!r}"
    assert param["ARN"].endswith(f":ssm:{ctx.region}::parameter{good}"), (
        f"ARN {param['ARN']!r} is not the Region's account-less parameter ARN for the name"
    )

    single = ssm.get_parameter(Name=good)["Parameter"]
    assert (single["Value"], single["Version"]) == (param["Value"], param["Version"]), (
        f"GetParameter served {(single['Value'], single['Version'])!r}, "
        f"GetParameters {(param['Value'], param['Version'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
