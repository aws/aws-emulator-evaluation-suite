"""certificate-status-filter-lists-request-until-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "certificate-status-filter-lists-request-until-deleted"
GROUP = "certificates"
SERVICES = ["lightsail"]

_ARN = re.compile(r"^arn:aws:lightsail:[a-z0-9-]+:\d{12}:Certificate/[0-9a-f-]{36}$")
_STATUSES = (
    "PENDING_VALIDATION",
    "ISSUED",
    "INACTIVE",
    "EXPIRED",
    "VALIDATION_TIMED_OUT",
    "REVOKED",
    "FAILED",
)
_TERMINAL = frozenset(_STATUSES) - {"PENDING_VALIDATION"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _names(ls, **filters) -> set[str]:
    """Every certificate name the listing returns, following pageToken to the end."""
    seen: set[str] = set()
    token = None
    for _ in range(50):
        kwargs = dict(filters)
        if token:
            kwargs["pageToken"] = token
        page = ls.get_certificates(**kwargs)
        seen.update(c["certificateName"] for c in page.get("certificates", []))
        token = page.get("nextPageToken")
        if not token:
            return seen
    raise AssertionError("GetCertificates kept returning nextPageToken after 50 pages")


def _settled_detail(ctx, ls, name: str) -> dict:
    """The certificate's detail once its status is one of the terminal statuses."""
    deadline = time.monotonic() + max(60.0, min(240.0, ctx.time_left() - 90))
    last = None
    while True:
        rows = ls.get_certificates(certificateName=name, includeCertificateDetails=True)[
            "certificates"
        ]
        last = rows[0].get("certificateDetail", {}) if rows else None
        if last and last.get("status") in _TERMINAL:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"certificate {name} never reached a terminal status: {last!r}")
        time.sleep(2)


def _converge(ctx, holds, failure: str) -> None:
    """Poll ``holds()`` until it is true, raising ``failure`` when the bounded wait runs out."""
    deadline = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 90))
    while True:
        if holds():
            return
        if time.monotonic() > deadline:
            raise AssertionError(failure)
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A requested certificate, once its status is terminal, lists under that status's filter and
    under no other status filter, and leaves every listing once deleted.

    Reference: https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_GetCertificates.html
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-ls-cert-")
    domain = f"{name}.example.com"

    made = ls.create_certificate(
        certificateName=name,
        domainName=domain,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: ls.delete_certificate(certificateName=name), "NotFoundException")
    )
    summary = made["certificate"]
    assert summary["certificateName"] == name, f"create echoed name {summary['certificateName']!r}"
    assert summary["domainName"] == domain, f"create echoed domain {summary['domainName']!r}"
    assert _ARN.match(summary["certificateArn"]), f"certificate ARN {summary['certificateArn']!r}"
    ops = made["operations"]
    assert [(o["operationType"], o["resourceName"]) for o in ops] == [
        ("CreateCertificate", name)
    ], f"create reported operations {ops!r}"

    detail = _settled_detail(ctx, ls, name)
    settled = detail["status"]
    assert detail["arn"] == summary["certificateArn"], (
        f"detail ARN {detail['arn']!r} differs from the ARN create returned"
    )
    assert detail["inUseResourceCount"] == 0, f"inUseResourceCount {detail['inUseResourceCount']!r}"
    assert {"key": "sim2real", "value": CHECK} in detail.get("tags", []), (
        f"detail tags were {detail.get('tags')!r}"
    )

    # A status-filtered listing converges on the detail's status a little later.
    _converge(ctx, lambda: name in _names(ls, certificateStatuses=[settled]),
              f"the {settled} filter never listed the certificate")
    others = [s for s in _STATUSES if s != settled]
    _converge(ctx, lambda: name not in _names(ls, certificateStatuses=others),
              f"a {settled} certificate kept listing under a filter of the other statuses")
    elsewhere = [s for s in others if name in _names(ls, certificateStatuses=[s])]
    assert elsewhere == [], f"a {settled} certificate also listed under {elsewhere!r}"
    assert name in _names(ls), "the unfiltered listing does not list the certificate"

    gone = ls.delete_certificate(certificateName=name)["operations"]
    assert [(o["operationType"], o["resourceName"], o["status"]) for o in gone] == [
        ("DeleteCertificate", name, "Succeeded")
    ], f"delete reported operations {gone!r}"

    _converge(ctx, lambda: name not in _names(ls), f"deleted certificate {name} is still listed")
    _converge(ctx, lambda: name not in _names(ls, certificateStatuses=[settled]),
              f"the {settled} filter still lists the deleted certificate")

    code, message = _refusal(lambda: ls.delete_certificate(certificateName=name))
    assert code == "NotFoundException", f"deleting the deleted certificate gave {code!r}"
    assert message == f"Requested resource not found: {{{name}}}", f"message was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
