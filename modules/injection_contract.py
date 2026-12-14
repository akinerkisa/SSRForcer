from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional


@dataclass(frozen=True)
class InjectionPoint:
    name: str
    executor_type: str
    supported: bool
    reason: Optional[str] = None


INJECTION_POINT_MAP: Dict[str, InjectionPoint] = {
    "query": InjectionPoint("query", "query", True),
    "form": InjectionPoint("form", "form", True),
    "json": InjectionPoint("json", "json", True),
    "graphql": InjectionPoint("graphql", "graphql", True),
    "xml": InjectionPoint("xml", "xml", True),
    "multipart": InjectionPoint("multipart", "multipart", True),
    "path": InjectionPoint("path", "path", True),
    "link": InjectionPoint("link", "resource", True),
    "js_endpoint": InjectionPoint("js_endpoint", "resource", True),
    "openapi_path": InjectionPoint("openapi_path", "resource", True),
    "header": InjectionPoint("header", "header", True),
    "cookie": InjectionPoint("cookie", "cookie", True),
    "fragment": InjectionPoint("fragment", "fragment", True),
}


def resolve_injection_point(raw_type: str) -> InjectionPoint:
    return INJECTION_POINT_MAP.get(raw_type or "", InjectionPoint(raw_type or "unknown", "unknown", False, "unknown injection point"))
