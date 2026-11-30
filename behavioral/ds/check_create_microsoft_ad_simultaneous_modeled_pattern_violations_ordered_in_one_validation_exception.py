"""create-microsoft-ad-simultaneous-modeled-pattern-violations-ordered-in-one-validation-exception."""

from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = (
    "create-microsoft-ad-simultaneous-modeled-pattern-violations-ordered-in-one-validation-exception"
)
GROUP = "create-microsoft-ad"
SERVICES = ["ds"]

_PASSWORD_PATTERN = (
    r"(?=^.{8,64}$)((?=.*\d)(?=.*[A-Z])(?=.*[a-z])|(?=.*\d)(?=.*[^A-Za-z0-9\s])(?=.*[a-z])"
    r"|(?=.*[^A-Za-z0-9\s])(?=.*[A-Z])(?=.*[a-z])|(?=.*\d)(?=.*[A-Z])(?=.*[^A-Za-z0-9\s]))^.*"
)
_NAME_PATTERN = r"^([a-zA-Z0-9]+[\\.-])+([a-zA-Z0-9])+$"
_VPC_ID_PATTERN = r"^(vpc-[0-9a-f]{8}|vpc-[0-9a-f]{17})$"
_SUBNET_ID_PATTERN = r"^(subnet-[0-9a-f]{8}|subnet-[0-9a-f]{17})$"
# Password is @sensitive, so its violation elides the value; the others are not, so theirs quote it.
_PASSWORD_VIOLATION = (
    "Value at 'password' failed to satisfy constraint: Member must satisfy regular expression "
    f"pattern: {_PASSWORD_PATTERN}"
)


def _name_violation(name: str) -> str:
    return (
        f"Value '{name}' at 'name' failed to satisfy constraint: Member must satisfy regular "
        f"expression pattern: {_NAME_PATTERN}"
    )


def _vpc_id_violation(vpc_id: str) -> str:
    return (
        f"Value '{vpc_id}' at 'vpcSettings.vpcId' failed to satisfy constraint: Member must "
        f"satisfy regular expression pattern: {_VPC_ID_PATTERN}"
    )


def _subnet_ids_violation(subnet_ids: list[str]) -> str:
    joined = ", ".join(subnet_ids)
    return (
        f"Value '[{joined}]' at 'vpcSettings.subnetIds' failed to satisfy constraint: Member "
        f"must satisfy constraint: [Member must satisfy regular expression pattern: "
        f"{_SUBNET_ID_PATTERN}, Member must not be null]"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMicrosoftAD aggregates every simultaneous modeled-pattern violation into one
    ValidationException in one fixed order regardless of which members break; breaking only
    one member reports exactly that one, and an all-valid request clears validation.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_CreateMicrosoftAD.html
    """
    ds = ctx.client("ds")
    label = ctx.unique_name("sim2realpw")
    bad_password = "alllowercaseletters"
    good_password = "Sim2Real#Pass99"
    good_vpc = {"VpcId": "vpc-0123456789abcdef0",
                "SubnetIds": ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1"]}
    bad_vpc_id = "bad-vpc-id"
    bad_subnet_ids = ["bad-subnet-1", "bad-subnet-2"]
    bad_vpc = {"VpcId": bad_vpc_id, "SubnetIds": bad_subnet_ids}

    def _create(name, password, vpc):
        return _error(lambda: ds.create_microsoft_ad(
            Name=name, Password=password, Edition="Standard", VpcSettings=vpc))

    # Both top-level members are simultaneously invalid: a single-label name and a
    # one-character-class password. Both violations are reported together, password's first.
    code, msg = _create(label, bad_password, good_vpc)
    assert code == "ValidationException", (
        f"a request breaking both name and password should be refused ValidationException, "
        f"got {code!r}: {msg}"
    )
    assert msg == f"2 validation errors detected: {_PASSWORD_VIOLATION}; {_name_violation(label)}", (
        f"both violations should be reported together, password's before name's: {msg!r}"
    )

    # Both VpcSettings members are simultaneously invalid: a malformed VpcId and a malformed
    # SubnetIds entry. Both violations are reported together, vpcId's first.
    code2, msg2 = _create(f"{label}.test", good_password, bad_vpc)
    assert code2 == "ValidationException", (
        f"a request breaking both vpcId and subnetIds should be refused ValidationException, "
        f"got {code2!r}: {msg2}"
    )
    assert msg2 == (
        f"2 validation errors detected: {_vpc_id_violation(bad_vpc_id)}; "
        f"{_subnet_ids_violation(bad_subnet_ids)}"
    ), f"both violations should be reported together, vpcId's before subnetIds': {msg2!r}"

    # Every modeled-pattern member is simultaneously invalid: the two pairwise orders above
    # still hold, interleaved into one fixed four-way order rather than two independent blocks.
    code3, msg3 = _create(label, bad_password, bad_vpc)
    assert code3 == "ValidationException", (
        f"a request breaking every modeled-pattern member should be refused ValidationException, "
        f"got {code3!r}: {msg3}"
    )
    assert msg3 == (
        f"4 validation errors detected: {_PASSWORD_VIOLATION}; {_vpc_id_violation(bad_vpc_id)}; "
        f"{_subnet_ids_violation(bad_subnet_ids)}; {_name_violation(label)}"
    ), f"all four violations should compose in one fixed order: {msg3!r}"

    # All-valid: every member clears validation, so the request reaches resource resolution and
    # fails only on the fabricated VPC — proving the refusals above are about the members each
    # one broke, not a blanket rejection of every CreateMicrosoftAD call.
    control, control_msg = _create(f"{label}.test", good_password, good_vpc)
    assert control == "ClientException", (
        f"an all-valid request must clear validation and fail on the absent VPC instead, "
        f"got {control!r}: {control_msg}"
    )
    assert re.fullmatch(
        r"Invalid VPC ID\. : RequestId: [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        control_msg,
    ), f"the surviving request should fail on the VPC with a request id: {control_msg!r}"

    # Effect absent: none of the four attempts left a directory behind under either name.
    names = _listed_names(ds)
    assert label not in names and f"{label}.test" not in names, (
        f"a refused or VPC-failed CreateMicrosoftAD call still listed a directory under "
        f"{label!r} or {label}.test"
    )


# ===== helpers =====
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
