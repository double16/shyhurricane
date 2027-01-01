"""Lightweight source-map lookup helpers shared by indexing and graph parsing."""

import json
import logging
from urllib.parse import urlsplit, urlunsplit

import httpx

logger = logging.getLogger(__name__)
MAX_SOURCE_MAP_BYTES = 40 * 1024 * 1024


def source_map_candidates(javascript_url: str) -> list[str]:
    parsed = urlsplit(javascript_url)
    if parsed.scheme not in {"http", "https"} or not parsed.path.lower().endswith(".js"):
        return []
    return [urlunsplit(parsed._replace(path=f"{parsed.path}{suffix}"))
            for suffix in (".map", ".MAP", "%2Emap", "%2EMAP")]


def javascript_url_from_map(map_url: str) -> str | None:
    parsed = urlsplit(map_url)
    for suffix in (".map", ".MAP", "%2Emap", "%2EMAP"):
        if parsed.path.endswith(suffix) and parsed.path[:-len(suffix)].lower().endswith(".js"):
            return urlunsplit(parsed._replace(path=parsed.path[:-len(suffix)]))
    return None


def _cached_map(store, map_url: str) -> str | None:
    if store is None:
        return None
    docs = store.filter_documents(filters={"field": "meta.url", "operator": "==", "value": map_url})
    eligible = [doc for doc in docs if doc.content and len(doc.content.encode("utf-8")) <= MAX_SOURCE_MAP_BYTES]
    if not eligible:
        return None

    def timestamp(doc) -> float:
        value = doc.meta.get("timestamp_float")
        return value if isinstance(value, (int, float)) else float("-inf")

    return max(eligible, key=timestamp).content


def _fetch_map(map_url: str, request_headers: dict) -> str | None:
    # Design decision (shyhurricane-a5b): TLS verification is intentionally
    # disabled. Assessment targets include staging environments with
    # self-signed certificates, and disabling verification for target fetches
    # is desired throughout this project. Callers gate this fetch on
    # open-world access; do not add verify=True without re-examining that.
    headers = {key: value for key, value in request_headers.items()
               if key.lower() in {"authorization", "cookie", "user-agent"}}
    try:
        with httpx.Client(timeout=5, follow_redirects=False, verify=False) as client:
            with client.stream("GET", map_url, headers=headers) as response:
                if response.status_code != 200:
                    return None
                data = bytearray()
                for chunk in response.iter_bytes():
                    data.extend(chunk)
                    if len(data) > MAX_SOURCE_MAP_BYTES:
                        return None
        return data.decode("utf-8")
    except (httpx.HTTPError, UnicodeDecodeError) as exc:
        logger.info("Source map request failed for %s: %s", map_url, exc)
        return None


def _valid_map(content: str | None) -> bool:
    if not content:
        return False
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return False
    return isinstance(data, dict) and data.get("version") == 3 and isinstance(data.get("sources"), list)


