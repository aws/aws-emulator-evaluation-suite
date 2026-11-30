"""A wire step's ``input.auth``: how it is signed, and what a SigV4 query signature holds."""

import re
from urllib.parse import unquote

#: SigV4 in the Authorization header, no signature, or SigV4 in the query string.
AUTH_MODES = ("sigv4", "unsigned", "presigned-query")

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

#: A query-signature value that names or proves the caller's credentials, in any message.
_SECRET_PARAM_RE = re.compile(
    r"((?:X-Amz-Credential|X-Amz-Security-Token|X-Amz-Signature)=)[^&\s\"'<>]*", re.IGNORECASE
)
REDACTED = "REDACTED"


def step_auth(step: dict) -> str:
    """The step's ``input.auth``, ``sigv4`` when it names none."""
    return (step.get("input") or {}).get("auth", "sigv4")


def auth_defect(step: dict) -> str | None:
    """Why the step's ``input.auth`` cannot sign it, or ``None`` when it can (or is absent).

    The presigner re-encodes the query one value per key, so a repeated key would be lost (the
    recorded signature parameters it replaces aside), and it frames no checksum.
    """
    auth = step_auth(step)
    if auth not in AUTH_MODES:
        return f"input.auth must be one of {list(AUTH_MODES)}"
    if auth == "presigned-query":
        inp = step.get("input") or {}
        names = [n for n in query_names(inp.get("path", "")) if n not in QUERY_AUTH_PARAMS]
        if len(set(names)) != len(names):
            return "a presigned-query step's query repeats a key"
        if inp.get("checksum"):
            return "a presigned-query step takes no input.checksum"
    return None


def query_names(path: str) -> list[str]:
    """The unquoted parameter names of ``path``'s query string, in order, repeats kept."""
    pairs = path.partition("?")[2].split("&")
    return [unquote(p.partition("=")[0]) for p in pairs if p]


def redact_query_auth(text: str) -> str:
    """``text`` with every SigV4 credential, session token and signature value redacted."""
    return _SECRET_PARAM_RE.sub(rf"\1{REDACTED}", text)
