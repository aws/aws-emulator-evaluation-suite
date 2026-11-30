"""register-certificate-unknown-directory-refused-before-body-validation."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "register-certificate-unknown-directory-refused-before-body-validation"
GROUP = "certificates"
SERVICES = ["ds"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterCertificate with BOTH an unknown directory and a non-PEM body is refused
    DirectoryDoesNotExistException: the directory lookup runs before the body is parsed, so its
    code wins. Positive control: ListCertificates on the same id is refused the same way.
    """
    ds = ctx.client("ds")
    missing = _unknown_directory_id()
    code, msg, rid = _error(lambda: ds.register_certificate(
        DirectoryId=missing, CertificateData="not-a-pem-" * 10, Type="ClientLDAPS"))
    assert code == "DirectoryDoesNotExistException", (
        f"an unknown directory should be refused before the body is parsed, got {code!r}: {msg}"
    )
    expected = f"Directory: '{missing}' does not exist. : RequestId: {rid}"
    assert msg == expected, f"expected message {expected!r}, got {msg!r}"

    control, control_msg, control_rid = _error(lambda: ds.list_certificates(DirectoryId=missing))
    assert control == "DirectoryDoesNotExistException", (
        f"control: ListCertificates on the same id should be refused DirectoryDoesNotExistException, "
        f"got {control!r}"
    )
    expected_control = f"Directory: '{missing}' does not exist. : RequestId: {control_rid}"
    assert control_msg == expected_control, (
        f"expected control message {expected_control!r}, got {control_msg!r}"
    )


def _error(fn) -> tuple[str, str, str]:
    """(code, message, request_id) fn() raises; RAISES when the call succeeds, never returns a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        rid = exc.response.get("ResponseMetadata", {}).get("RequestId")
        return err["Code"], err.get("Message", ""), rid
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
