"""describe-configuration-templates-dotted-service-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-configuration-templates-dotted-service-name-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_PATTERN_MESSAGE = (
    "1 validation error detected: Value at 'service' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [\\w_-]*"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _templates_for(logs, service: str) -> list[dict]:
    """Every configuration template the service filter selects, across all pages."""
    out: list[dict] = []
    kwargs = {"service": service, "limit": 50}
    while True:
        page = logs.describe_configuration_templates(**kwargs)
        out.extend(page.get("configurationTemplates", []))
        token = page.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A service filter takes only word characters, underscores and hyphens: a name with a
    dot is refused by its pattern, while the same name with an underscore is a valid filter.
    """
    logs = ctx.client("logs")

    first = logs.describe_configuration_templates(limit=1).get("configurationTemplates", [])
    assert len(first) == 1, f"an unfiltered lookup returned {len(first)} templates, expected 1"
    published = first[0]["service"]
    selected = _templates_for(logs, published)
    assert selected, f"filtering by the published service {published!r} selected no template"
    strays = sorted({t["service"] for t in selected} - {published})
    assert not strays, f"filtering by {published!r} also selected services {strays!r}"

    word_name = ctx.unique_name("sim2real_svc_")
    dotted_name = word_name.replace("_", ".", 1)
    hyphen_name = word_name.replace("_", "-")

    got = _refusal(lambda: logs.describe_configuration_templates(service=dotted_name))
    assert got == ("ValidationException", _PATTERN_MESSAGE), (
        f"a service name with a dot answered {got!r}"
    )

    for legal in (word_name, hyphen_name):
        none = _templates_for(logs, legal)
        assert none == [], f"the unpublished service name {legal!r} selected templates {none!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
