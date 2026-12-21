"""Public vulnerability feeds: CISA KEV, NVD API 2.0 and FIRST EPSS. A failing feed never fails a run."""
from __future__ import annotations

import dataclasses
import re
import json
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Callable

from attesta.exposure.models import Affected, Cve

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
MAX_BYTES = 5_000_000
MAX_WINDOW_DAYS = 120
NVD_PAGE = 200
MAX_REQUESTS = 5  # per feed per run; keeps NVD inside 5 requests per 30 seconds without a key

Http = Callable[[str, dict], dict]


def default_http(url: str, headers: dict) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "Attesta-Feed-Sync/1.0", **headers})
    with urllib.request.urlopen(req, timeout=20) as r:  # noqa: S310 - fixed https URLs above
        if r.status != 200:
            raise RuntimeError(f"HTTP {r.status}")
        raw = r.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise RuntimeError("response too large")
    return json.loads(raw)


def _dicts(items):
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


def parse_kev(doc) -> dict[str, dict]:
    out = {}
    for v in _dicts((doc or {}).get("vulnerabilities") if isinstance(doc, dict) else None):
        cid = v.get("cveID")
        if isinstance(cid, str) and cid.startswith("CVE-"):
            out[cid] = {"added": str(v.get("dateAdded", "")), "product": str(v.get("product", "")),
                        "summary": str(v.get("shortDescription", ""))[:1000]}
    return out


def parse_epss(doc) -> dict[str, float]:
    out = {}
    for v in _dicts((doc or {}).get("data") if isinstance(doc, dict) else None):
        try:
            out[str(v["cve"])] = float(v["epss"])
        except (KeyError, TypeError, ValueError):
            continue
    return out


def _score(metrics) -> float | None:
    if not isinstance(metrics, dict):
        return None
    for key in ("cvssMetricV31", "cvssMetricV30"):
        for m in _dicts(metrics.get(key)):
            try:
                return float(m["cvssData"]["baseScore"])
            except (KeyError, TypeError, ValueError):
                continue
    return None


def _affected(configs) -> tuple[Affected, ...]:
    out = []
    for conf in _dicts(configs):
        for node in _dicts(conf.get("nodes")):
            for m in _dicts(node.get("cpeMatch")):
                parts = str(m.get("criteria", "")).split(":")
                if not m.get("vulnerable") or len(parts) < 5 or not parts[4]:
                    continue
                start = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                end = m.get("versionEndIncluding") or m.get("versionEndExcluding")
                exact = parts[5] if len(parts) > 5 and parts[5] not in ("*", "-", "") else None
                if exact and not (start or end):
                    out.append(Affected(parts[4], parts[3] or None, exact, True, exact, True))
                    continue
                out.append(Affected(parts[4], parts[3] or None, start, bool(m.get("versionStartIncluding")),
                                    end, bool(m.get("versionEndIncluding"))))
    return tuple(out)


def _ts(s) -> int:
    try:
        return int(datetime.fromisoformat(str(s)).replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        return 0


def parse_nvd(doc) -> list[Cve]:
    out = []
    for v in _dicts((doc or {}).get("vulnerabilities") if isinstance(doc, dict) else None):
        c = v.get("cve")
        if not isinstance(c, dict) or not isinstance(c.get("id"), str):
            continue
        desc = next((d.get("value", "") for d in _dicts(c.get("descriptions")) if d.get("lang") == "en"), "")
        out.append(Cve(c["id"], str(desc)[:2000], False, None, _score(c.get("metrics")),
                       _affected(c.get("configurations")), _ts(c.get("published"))))
    return out


@dataclasses.dataclass
class FeedResult:
    new_cve_ids: list[str]
    status: dict[str, str]


def _record(store, name, ok, err="", count=None, cursor=None, now=0):
    item = store.get("FEED", name) or {"last_success": 0, "last_error": "", "count": 0, "cursor": None}
    if ok:
        item.update(last_success=now, last_error="")
        if count is not None:
            item["count"] = count
        if cursor is not None:
            item["cursor"] = cursor
    else:
        item["last_error"] = err[:200]
    store.put("FEED", name, item)


def _iso(t: int) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def _fetch_nvd(store, http, now, api_key):
    """Returns (cves, resume). resume is None when the window was read to the end; otherwise it says where to continue."""
    feed = store.get("FEED", "nvd") or {}
    resume = feed.get("resume") or {}
    start = max(int(feed.get("cursor") or now - 86400), now - MAX_WINDOW_DAYS * 86400)
    end, index = int(resume.get("end", now)), int(resume.get("index", 0))
    headers = {"apiKey": api_key} if api_key else {}
    found = []
    for _ in range(MAX_REQUESTS):
        q = urllib.parse.urlencode({"lastModStartDate": _iso(start), "lastModEndDate": _iso(end),
                                    "resultsPerPage": NVD_PAGE, "startIndex": index}, safe=":")
        doc = http(f"{NVD_URL}?{q}", headers)
        if not isinstance(doc, dict) or "vulnerabilities" not in doc:
            raise ValueError("unexpected NVD response")
        found += parse_nvd(doc)
        index += NVD_PAGE
        if index >= int(doc.get("totalResults", 0) or 0):
            return found, None
    return found, {"end": end, "index": index}


_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _fetch_epss(http, ids):
    out, ids = {}, [i for i in ids if _CVE_ID.fullmatch(i)]
    for i in range(0, min(len(ids), 50 * MAX_REQUESTS), 50):
        out.update(parse_epss(http(f"{EPSS_URL}?cve={','.join(ids[i:i + 50])}", {})))
    return out


def sync_feeds(store, http: Http, now: int, api_key: str | None = None, templates: dict | None = None) -> FeedResult:
    status, kev, nvd, epss = {}, {}, [], {}
    try:
        doc = http(KEV_URL, {})
        if not isinstance(doc, dict) or "vulnerabilities" not in doc:
            raise ValueError("unexpected KEV response")
        kev = parse_kev(doc)
        status["kev"] = "ok"
        _record(store, "kev", True, count=len(kev), now=now)
    except Exception as e:
        status["kev"] = f"error: {str(e)[:100]}"
        _record(store, "kev", False, str(e))
    try:
        nvd, resume = _fetch_nvd(store, http, now, api_key)
        status["nvd"] = "ok" if resume is None else "ok (more to read next run)"
        if resume is None:
            done = int((store.get("FEED", "nvd") or {}).get("resume", {}).get("end", now))
            _record(store, "nvd", True, count=len(nvd), cursor=done, now=now)
            item = store.get("FEED", "nvd") or {}
            item.pop("resume", None)
            store.put("FEED", "nvd", item)
        else:
            _record(store, "nvd", True, count=len(nvd), now=now)
            item = store.get("FEED", "nvd") or {}
            item["resume"] = resume
            store.put("FEED", "nvd", item)
    except Exception as e:
        status["nvd"] = f"error: {str(e)[:100]}"
        _record(store, "nvd", False, str(e))

    existing = {i["id"]: Cve.from_dict(i) for i in store.query("CVE")}
    merged: dict[str, Cve] = {c.id: c for c in nvd}
    for cid, k in kev.items():
        if cid not in merged:
            merged[cid] = existing.get(cid) or Cve(cid, k["summary"], True, None, None, (), 0)
    try:
        wanted = [c.id for c in nvd] + sorted(i for i in merged if i not in {c.id for c in nvd} and (existing.get(i) is None or existing[i].epss is None))
        epss = _fetch_epss(http, list(dict.fromkeys(wanted)))
        status["epss"] = "ok"
        _record(store, "epss", True, count=len(epss), now=now)
    except Exception as e:
        status["epss"] = f"error: {str(e)[:100]}"
        _record(store, "epss", False, str(e))

    new_ids = []
    for cid, c in merged.items():
        old = existing.get(cid)
        c = dataclasses.replace(
            c, kev=c.kev or cid in kev or bool(old and old.kev),
            epss=epss.get(cid, old.epss if old else None),
            cvss=c.cvss if c.cvss is not None else (old.cvss if old else None),
            affected=c.affected or (old.affected if old else ()),
            summary=c.summary or (old.summary if old else ""),
            template_ids=tuple((templates or {}).get(cid) or (old.template_ids if old else ())))
        if old is None or (c.kev and not old.kev) or (c.affected and not old.affected):
            new_ids.append(cid)
        if old is None or c != old:
            store.put("CVE", cid, c.to_dict())
    return FeedResult(sorted(new_ids), status)
