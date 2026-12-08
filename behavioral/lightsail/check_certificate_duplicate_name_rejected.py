"""certificate-duplicate-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "certificate-duplicate-name-rejected"
GROUP = "certificates"
SERVICES = ["lightsail"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; a call that succeeds raises instead."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted when a refusal was expected: {reply!r}")


def _all_names(ls) -> set[str]:
    out: set[str] = set()
    token = None
    for _ in range(50):
        page = ls.get_certificates(**({"pageToken": token} if token else {}))
        out.update(c["certificateName"] for c in page.get("certificates", []))
        token = page.get("nextPageToken")
        if not token:
            return out
    raise AssertionError("GetCertificates paged past 50 pages")


def _domain_of(ctx, ls, name: str) -> str:
    """The domain name the certificate reports once its detail is filled in."""
    deadline = time.monotonic() + max(60.0, min(180.0, ctx.time_left() - 120))
    while True:
        rows = ls.get_certificates(certificateName=name, includeCertificateDetails=True)[
            "certificates"
        ]
        domain = rows[0].get("certificateDetail", {}).get("domainName") if rows else None
        if domain:
            return domain
        if time.monotonic() > deadline:
            raise AssertionError(f"certificate {name} never reported its domain: {rows!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second certificate request under a name in use is refused and leaves the first
    certificate's domain unchanged; once that one is deleted the identical request succeeds.
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-ls-cert-")
    first_domain = f"{name}.example.com"
    second_domain = f"alt.{name}.example.com"
    labels = [{"key": "sim2real", "value": CHECK}]

    ls.create_certificate(certificateName=name, domainName=first_domain, tags=labels)
    ctx.on_cleanup(
        _teardown(lambda: ls.delete_certificate(certificateName=name), "NotFoundException")
    )
    assert _domain_of(ctx, ls, name) == first_domain, "the first certificate lost its domain"

    def second():
        return ls.create_certificate(certificateName=name, domainName=second_domain, tags=labels)

    code, message = _rejection(second)
    assert code == "InvalidInputException", f"a duplicate name gave {code!r}: {message!r}"
    assert message == f"The resource {name} already exist", f"message was {message!r}"
    held = _domain_of(ctx, ls, name)
    assert held == first_domain, f"the refused request changed the domain to {held!r}"

    ls.delete_certificate(certificateName=name)
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 90))
    while True:
        if name not in _all_names(ls):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"certificate {name} was still listed after its delete")
        time.sleep(2)

    again = second()["certificate"]
    assert (again["certificateName"], again["domainName"]) == (name, second_domain), (
        f"the identical request after the delete returned {again!r}"
    )
    renewed = _domain_of(ctx, ls, name)
    assert renewed == second_domain, f"the new certificate holds domain {renewed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
