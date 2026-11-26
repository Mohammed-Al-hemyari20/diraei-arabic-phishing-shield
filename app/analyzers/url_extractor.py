from __future__ import annotations
import re
from typing import List, Optional

URL_EXTRACT_RE = re.compile(r'(?:https?://|www\.)[^\s<>\]\)"\'،]+', re.I)


def defang_url(url: str) -> str:
    """Render URL non-clickable for safe display."""
    s = str(url or "").strip()
    s = re.sub(r"^https://", "hxxps://", s, flags=re.I)
    s = re.sub(r"^http://", "hxxp://", s, flags=re.I)
    return s.replace(".", "[.]")


def extract_urls(message_text: Optional[str] = None, explicit_url: Optional[str] = None) -> List[str]:
    """Extract and deduplicate URLs purely as strings. Never makes network calls."""
    seen = set()
    urls: List[str] = []

    if message_text:
        for raw_match in URL_EXTRACT_RE.findall(message_text):
            cleaned = raw_match.rstrip(".,;:!؟)>\"'")
            key = cleaned.lower()
            if cleaned and key not in seen:
                seen.add(key)
                urls.append(cleaned)

    if explicit_url:
        cleaned = explicit_url.strip()
        key = cleaned.lower()
        if cleaned and key not in seen:
            seen.add(key)
            urls.append(cleaned)

    return urls
