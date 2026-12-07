import hashlib


def safe_id(fid: str) -> str:
    """Finding ids are ARNs; hash them into short, URL-safe keys."""
    return hashlib.sha256(fid.encode()).hexdigest()[:24]
