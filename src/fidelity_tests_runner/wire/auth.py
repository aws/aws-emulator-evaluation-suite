"""A wire step's ``input.auth``: how it is signed, and what a query signature holds."""

import re
from urllib.parse import unquote

#: SigV4 in the Authorization header, no signature, SigV4 in the query string, or S3's SigV2 query
#: signature (``AWSAccessKeyId``, ``Expires``, ``Signature``).
AUTH_MODES = ("sigv4", "unsigned", "presigned-query", "presigned-query-sigv2")

#: The modes signed in the query string.
PRESIGNED_MODES = frozenset({"presigned-query", "presigned-query-sigv2"})

#: The query parameters a SigV4 query signature consists of; a presigned step's own replace them.
QUERY_AUTH_PARAMS = frozenset(
    {
        "X-Amz-Algorithm",
        "X-Amz-Credential",
        "X-Amz-Date",
        "X-Amz-Expires",
        "X-Amz-SignedHeaders",
        "X-Amz-Signature",
        "X-Amz-Security-Token",
    }
)

#: The query parameters S3's SigV2 query signature consists of.
SIGV2_QUERY_AUTH_PARAMS = frozenset(
    {"AWSAccessKeyId", "Expires", "Signature", "x-amz-security-token"}
)

#: A query-signature value that names or proves the caller's credentials, in any message.
_SECRET_PARAM_RE = re.compile(
    r"((?:X-Amz-Credential|X-Amz-Security-Token|X-Amz-Signature|AWSAccessKeyId|Signature)=)"
    r"[^&\s\"'<>]*",
    re.IGNORECASE,
)
REDACTED = "REDACTED"


def step_auth(step: dict) -> str:
    """The step's ``input.auth``, ``sigv4`` when it names none."""
    return (step.get("input") or {}).get("auth", "sigv4")


def query_auth_params(step: dict) -> frozenset[str]:
    """The query parameters the step's presigned signature consists of; its own replace them."""
    return (
        SIGV2_QUERY_AUTH_PARAMS if step_auth(step) == "presigned-query-sigv2" else QUERY_AUTH_PARAMS
    )


def auth_defect(step: dict) -> str | None:
    """Why the step's ``input.auth`` cannot sign it, or ``None`` when it can (or is absent).

    The presigner re-encodes the query one value per key, so a repeated key would be lost (the
    recorded signature parameters it replaces aside), and it frames no checksum. SigV2 signs only
    S3, and a CORS preflight (``OPTIONS``) carries no credentials.
    """
    auth = step_auth(step)
    inp = step.get("input") or {}
    if auth not in AUTH_MODES:
        return f"input.auth must be one of {list(AUTH_MODES)}"
    if inp.get("method") == "OPTIONS" and auth != "unsigned":
        return (
            "an OPTIONS step is a CORS preflight, which is sent unsigned: set input.auth unsigned"
        )
    if auth in PRESIGNED_MODES:
        signature = query_auth_params(step)
        names = [n for n in query_names(inp.get("path", "")) if n not in signature]
        if len(set(names)) != len(names):
            return "a presigned-query step's query repeats a key"
        if inp.get("checksum"):
            return "a presigned-query step takes no input.checksum"
    if auth == "presigned-query-sigv2" and step.get("service") != "s3":
        return "presigned-query-sigv2 signs S3 operations only"
    return None


def query_names(path: str) -> list[str]:
    """The unquoted parameter names of ``path``'s query string, in order, repeats kept."""
    pairs = path.partition("?")[2].split("&")
    return [unquote(p.partition("=")[0]) for p in pairs if p]


def redact_query_auth(text: str) -> str:
    """``text`` with every query-signature credential, session token and signature redacted."""
    return _SECRET_PARAM_RE.sub(rf"\1{REDACTED}", text)
