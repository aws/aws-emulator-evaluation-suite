"""create-microsoft-ad-single-label-domain-name-rejected-validation."""

from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "create-microsoft-ad-single-label-domain-name-rejected-validation"
GROUP = "create-microsoft-ad"
SERVICES = ["ds"]

#: Not a secret: the throwaway admin password of a directory this check never manages to create.
_PASSWORD = "Sim2Real-Test-Passw0rd!"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMicrosoftAD with a one-label domain name (no dot) is refused ValidationException on the
    name member, decided before any VPC is consulted. Positive control: the same request with the
    name qualified passes that check and fails only on the fabricated VPC, with ClientException.
    """
    ds = ctx.client("ds")
    label = ctx.unique_name("sim2realsl")
    vpc = {"VpcId": "vpc-0123456789abcdef0",
           "SubnetIds": ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1"]}
    code, msg = _error(lambda: ds.create_microsoft_ad(
        Name=label, Password=_PASSWORD, Edition="Standard", VpcSettings=vpc))
    assert code == "ValidationException", (
        f"a single-label directory name should be refused ValidationException, got {code!r}: {msg}"
    )
    expected_msg = (
        f"1 validation error detected: Value '{label}' at 'name' failed to satisfy constraint: "
        r"Member must satisfy regular expression pattern: ^([a-zA-Z0-9]+[\\.-])+([a-zA-Z0-9])+$"
    )
    assert msg == expected_msg, f"the refusal message should match the name pattern exactly: {msg!r}"
    control, cmsg = _error(lambda: ds.create_microsoft_ad(
        Name=f"{label}.test", Password=_PASSWORD, Edition="Standard", VpcSettings=vpc))
    assert control == "ClientException", (
        f"control: the qualified name should pass validation and be refused on the fabricated VPC "
        f"with ClientException, got {control!r}: {cmsg}"
    )
    assert re.fullmatch(
        r"Invalid VPC ID\. : RequestId: [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        cmsg,
    ), f"control: the refusal should be exactly the VPC message with a request id: {cmsg!r}"


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; RAISES when the call succeeds, never returns a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _unknown_directory_id() -> str:
    """A well-formed id (``^d-[0-9a-f]{10}$``) no directory carries: random, so never a real one."""
    import uuid

    return "d-" + uuid.uuid4().hex[:10]


def _listed_ids(ds) -> set[str]:
    """Every directory id DescribeDirectories serves, following NextToken."""
    ids: set[str] = set()
    kwargs: dict = {}
    while True:
        page = ds.describe_directories(**kwargs)
        ids.update(d["DirectoryId"] for d in page.get("DirectoryDescriptions", []))
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


def _listed_names(ds) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {}
    while True:
        page = ds.describe_directories(**kwargs)
        names.update(d["Name"] for d in page.get("DirectoryDescriptions", []))
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
