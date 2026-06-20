import re
import json
import sqlite3
import secrets
import tempfile
from datetime import datetime, timezone
from typing import Dict, Any, Tuple, Optional, List

import requests
from flask import Flask, render_template, request, redirect, url_for, flash, session, g, send_file
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from config import Config


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    login_manager = LoginManager()
    login_manager.login_view = "login"
    login_manager.init_app(app)

    # ----------------------------
    # DB helpers
    # ----------------------------
    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DB_PATH"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def get_columns(db, table: str):
        rows = db.execute(f"PRAGMA table_info({table})").fetchall()
        return {r["name"] for r in rows}

    def add_column_safe(db, table: str, coldef: str):
        try:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {coldef}")
        except sqlite3.OperationalError:
            pass

    def init_db():
        db = get_db()
        db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """)
        db.execute("""
        CREATE TABLE IF NOT EXISTS lists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            list_type TEXT CHECK(list_type IN ('WHITELIST','BLACKLIST')) NOT NULL,
            indicator_type TEXT CHECK(indicator_type IN ('COMPANY_NAME','DOMAIN','LINKEDIN_URL','GOOGLE_URL','WEBSITE_URL','PHONE')) NOT NULL,
            indicator_value TEXT NOT NULL,
            reason TEXT,
            created_by_user_id INTEGER,
            created_at TEXT NOT NULL,
            is_active INTEGER DEFAULT 1,
            FOREIGN KEY (created_by_user_id) REFERENCES users(id)
        );
        """)
        db.execute("""CREATE INDEX IF NOT EXISTS idx_lists_lookup
                      ON lists(indicator_type, lower(indicator_value), list_type, is_active);""")
        db.execute("""
        CREATE TABLE IF NOT EXISTS verifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            query_raw TEXT NOT NULL,
            query_normalized TEXT NOT NULL,
            created_at TEXT NOT NULL,
            status TEXT,
            legitimacy_score INTEGER,
            verdict TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        """)
        db.execute("""
        CREATE TABLE IF NOT EXISTS osint_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            verification_id INTEGER NOT NULL,
            source_name TEXT NOT NULL,
            fetched_at TEXT NOT NULL,
            success INTEGER NOT NULL,
            raw_json TEXT,
            summary_json TEXT,
            source_url TEXT,
            FOREIGN KEY (verification_id) REFERENCES verifications(id)
        );
        """)
        db.execute("""CREATE INDEX IF NOT EXISTS idx_verifications_user_time
                      ON verifications(user_id, created_at);""")
        db.execute("""CREATE INDEX IF NOT EXISTS idx_osint_verification
                      ON osint_results(verification_id, source_name);""")

        cols = get_columns(db, "verifications")
        for coldef in [
            "company_name TEXT", "exists_status TEXT",
            "address_my TEXT", "address_overseas TEXT", "address_selected TEXT",
            "address_source TEXT", "address_scope TEXT", "address_consistency TEXT",
            "website_url TEXT", "linkedin_url TEXT", "domain TEXT", "phone TEXT",
            "domain_age_text TEXT", "financial_report_status TEXT",
            "official_website_status TEXT", "linkedin_status TEXT",
            "ssm_link TEXT", "pdrm_link TEXT", "registration_no TEXT"
        ]:
            if coldef.split()[0] not in cols:
                add_column_safe(db, "verifications", coldef)
        db.commit()

    @app.before_request
    def _ensure_db():
        init_db()

    # ----------------------------
    # User model
    # ----------------------------
    class User(UserMixin):
        def __init__(self, user_id: int, email: str):
            self.id = str(user_id)
            self.email = email

        @staticmethod
        def get_by_id(user_id: str):
            db = get_db()
            row = db.execute("SELECT id, email FROM users WHERE id=?", (user_id,)).fetchone()
            return User(row["id"], row["email"]) if row else None

        @staticmethod
        def get_by_email(email: str):
            db = get_db()
            return db.execute(
                "SELECT id, email, password_hash FROM users WHERE lower(email)=lower(?)",
                (email,),
            ).fetchone()

    @login_manager.user_loader
    def load_user(user_id):
        return User.get_by_id(user_id)

    # ----------------------------
    # CSRF / CAPTCHA
    # ----------------------------
    def ensure_csrf():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)

    def validate_csrf(token: str) -> bool:
        return token and session.get("csrf_token") and secrets.compare_digest(token, session["csrf_token"])

    @app.before_request
    def _csrf_setup():
        ensure_csrf()

    def new_captcha(length: int = 6):
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        code = "".join(secrets.choice(alphabet) for _ in range(length))
        session["captcha_answer"] = code
        session["captcha_q"] = code

    def verify_captcha(user_answer: str) -> bool:
        expected = session.get("captcha_answer")
        if expected is None or user_answer is None:
            return False
        return user_answer.strip() == expected

    EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

    def is_valid_email(email: str) -> bool:
        return bool(email and EMAIL_RE.match(email.strip()))

    def strong_password(pw: str) -> bool:
        return bool(pw) and len(pw) >= 8

    # ----------------------------
    # Input parsing
    # ----------------------------
    def normalize_company_name(n: str) -> str:
        if not n:
            return ""
        n = n.strip().lower()
        n = re.sub(r"[\.\,\(\)\-_/]", " ", n)
        n = re.sub(r"\s+", " ", n).strip()
        for sfx in ["sdn bhd", "sdn. bhd", "bhd", "berhad", "limited", "ltd", "inc", "llc"]:
            n = n.replace(sfx, "").strip()
        return re.sub(r"\s+", " ", n).strip()

    def normalize_url(u: str) -> str:
        if not u:
            return ""
        u = u.strip()
        if u.startswith("www."):
            u = "https://" + u
        return u

    def looks_like_domain(s: str) -> bool:
        s = (s or "").strip()
        if " " in s or s.startswith("http://") or s.startswith("https://"):
            return False
        return bool(re.match(r"^[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}$", s))

    def parse_search_input(q: str) -> Dict[str, str]:
        raw = (q or "").strip()
        if not raw:
            return {"company_name": "", "linkedin_url": "", "google_url": "", "website_url": "", "raw": ""}
        s = raw.strip()
        if looks_like_domain(s):
            return {"company_name": "", "linkedin_url": "", "google_url": "", "website_url": "https://" + s, "raw": raw}
        if s.startswith("http://") or s.startswith("https://") or s.startswith("www."):
            url = normalize_url(s)
            low = url.lower()
            if "linkedin.com/company/" in low:
                m = re.search(r"linkedin\.com/company/([^/?#]+)", low)
                company_slug = ""
                if m:
                    company_slug = m.group(1).replace("-", " ").strip()
                return {
                    "company_name": normalize_company_name(company_slug),
                    "linkedin_url": url,
                    "google_url": "",
                    "website_url": "",
                    "raw": raw
                }
            if ("google.com" in low) or ("goo.gl" in low) or ("g.page" in low) or ("maps.app.goo.gl" in low):
                return {"company_name": "", "linkedin_url": "", "google_url": url, "website_url": "", "raw": raw}
            return {"company_name": "", "linkedin_url": "", "google_url": "", "website_url": url, "raw": raw}
        return {"company_name": normalize_company_name(s), "linkedin_url": "", "google_url": "", "website_url": "", "raw": raw}

    def extract_domain_from_url(url: str) -> str:
        if not url:
            return ""
        m = re.search(r"https?://([^/]+)/?", url.strip(), re.I)
        if not m:
            return ""
        return m.group(1).lower().split(":")[0]

    # ----------------------------
    # Whitelist / blacklist
    # ----------------------------
    def check_lists(company_name: str, linkedin_url: str, google_url: str, website_url: str, domain: str, phone: str = ""):
        db = get_db()
        indicators = [
            ("COMPANY_NAME", company_name), ("LINKEDIN_URL", linkedin_url),
            ("GOOGLE_URL", google_url), ("WEBSITE_URL", website_url),
            ("DOMAIN", domain), ("PHONE", phone),
        ]
        for itype, val in indicators:
            val = (val or "").strip()
            if not val:
                continue
            row = db.execute("""
                SELECT list_type, reason, indicator_type, indicator_value
                FROM lists
                WHERE indicator_type=? AND lower(indicator_value)=lower(?) AND is_active=1
                ORDER BY id DESC LIMIT 1
            """, (itype, val)).fetchone()
            if row:
                return row["list_type"], row["reason"], row["indicator_type"], row["indicator_value"]
        return None, None, None, None

    def _parse_domain_age(domain_age_text: str) -> Tuple[Optional[int], Optional[int], Optional[int]]:
        t = (domain_age_text or "").lower().strip()
        nums = re.findall(r"\d+", t)
        if not nums:
            return None, None, None
        n = int(nums[0])
        if "year" in t:
            return n, None, None
        if "month" in t:
            return None, n, None
        if "day" in t:
            return None, None, n
        return None, None, None

    def upsert_list_entry(list_type: str, indicator_type: str, indicator_value: str, reason: str, created_by_user_id: Optional[int] = None) -> bool:
        if list_type not in ("WHITELIST", "BLACKLIST"):
            return False
        if indicator_type not in ("COMPANY_NAME", "DOMAIN", "LINKEDIN_URL", "GOOGLE_URL", "WEBSITE_URL", "PHONE"):
            return False
        val = (indicator_value or "").strip()
        if not val:
            return False
        db = get_db()
        exists = db.execute("""
            SELECT id FROM lists
            WHERE list_type=? AND indicator_type=? AND lower(indicator_value)=lower(?) AND is_active=1
            ORDER BY id DESC LIMIT 1
        """, (list_type, indicator_type, val)).fetchone()
        if exists:
            return False
        db.execute("""
            INSERT INTO lists (list_type, indicator_type, indicator_value, reason, created_by_user_id, created_at, is_active)
            VALUES (?,?,?,?,?,?,1)
        """, (list_type, indicator_type, val, reason, created_by_user_id, datetime.utcnow().isoformat()))
        db.commit()
        return True

    def auto_classify_list(*, current_list_type: Optional[str], company_name: str, domain: str, website_url: str,
                           linkedin_url: str, domain_age_text: str, address_consistency: str,
                           legitimacy_score: int, exists_status: str, created_by_user_id: Optional[int]):
        if current_list_type in ("WHITELIST", "BLACKLIST"):
            return current_list_type, None, None, None
        has_website = bool((website_url or "").strip())
        has_linkedin = bool((linkedin_url or "").strip())
        mismatch = address_consistency == "MISMATCH"
        years, months, days = _parse_domain_age(domain_age_text or "")
        domain_old = years is not None and years >= 3
        domain_very_new = (months is not None and months < 6) or (days is not None and days < 30)
        auto_white = exists_status == "EXISTS" and legitimacy_score >= 80 and (has_website or has_linkedin) and not mismatch and (domain_old or (years is not None and years >= 1))
        auto_black = (exists_status == "NOT_FOUND" or legitimacy_score < 50) and (not has_website) and (not has_linkedin) and (domain_very_new or mismatch)
        if auto_white:
            reason = "Auto-added by system rules: strong legitimacy indicators detected."
            if domain:
                upsert_list_entry("WHITELIST", "DOMAIN", domain, reason, created_by_user_id)
                return "WHITELIST", reason, "DOMAIN", domain
            upsert_list_entry("WHITELIST", "COMPANY_NAME", company_name, reason, created_by_user_id)
            return "WHITELIST", reason, "COMPANY_NAME", company_name
        if auto_black:
            reason = "Auto-added by system rules: multiple high-risk indicators detected."
            if domain:
                upsert_list_entry("BLACKLIST", "DOMAIN", domain, reason, created_by_user_id)
                return "BLACKLIST", reason, "DOMAIN", domain
            upsert_list_entry("BLACKLIST", "COMPANY_NAME", company_name, reason, created_by_user_id)
            return "BLACKLIST", reason, "COMPANY_NAME", company_name
        return None, None, None, None

    # ----------------------------
    # OSINT sources
    # ----------------------------
    def fetch_openalex(name: str) -> Dict[str, Any]:
        if not name:
            return {"found": False, "source_url": None, "summary": {"status": "Not queried"}}
        url = "https://api.openalex.org/institutions"
        params = {"search": name, "per_page": 1}
        try:
            r = requests.get(url, params=params, timeout=8)
            if r.status_code != 200:
                return {"found": False, "source_url": r.url, "summary": {"status": f"HTTP {r.status_code}"}}
            data = r.json()
            results = data.get("results") or []
            if not results:
                return {"found": False, "source_url": r.url, "summary": {"status": "Not found"}}
            top = results[0]
            friendly_url = "https://openalex.org/institutions?page=1&filter=display_name.search:" + requests.utils.quote(name)
            return {
                "found": True,
                "source_url": friendly_url,
                "summary": {"status": "Found", "name": top.get("display_name")},
                "raw": top
            }
        except Exception as e:
            return {"found": False, "source_url": None, "summary": {"status": f"Error: {type(e).__name__}"}}

    def fetch_gleif(name: str) -> Dict[str, Any]:
        if not name:
            return {"found": False, "source_url": None, "summary": {"status": "Not queried"}}
        url = "https://api.gleif.org/api/v1/lei-records"
        params = {"filter[entity.legalName]": name, "page[size]": 1}
        try:
            r = requests.get(url, params=params, timeout=8)
            if r.status_code != 200:
                return {"found": False, "source_url": r.url, "summary": {"status": f"HTTP {r.status_code}"}}
            data = r.json()
            records = data.get("data") or []
            if not records:
                return {"found": False, "source_url": r.url, "summary": {"status": "Not found"}}
            rec = records[0]
            attrs = rec.get("attributes") or {}
            entity = attrs.get("entity") or {}
            addr = entity.get("legalAddress") or {}
            address_str = ", ".join([x for x in [
                addr.get("addressLines", [""])[0] if addr.get("addressLines") else "",
                addr.get("city"), addr.get("region"), addr.get("country"), addr.get("postalCode")
            ] if x])
            summary = {
                "status": "Found",
                "legal_name": (entity.get("legalName") or {}).get("name"),
                "address": address_str,
                "registration_status": (attrs.get("registration") or {}).get("registrationStatus")
            }
            friendly_url = "https://search.gleif.org/#/search/simpleSearch=" + requests.utils.quote(name)
            return {
                "found": True,
                "source_url": friendly_url,
                "summary": summary,
                "raw": rec
            }
        except Exception as e:
            return {"found": False, "source_url": None, "summary": {"status": f"Error: {type(e).__name__}"}}

    def fetch_osm(name: str, countrycodes: Optional[str] = None) -> Dict[str, Any]:
        if not name:
            return {"found": False, "source_url": None, "summary": {"status": "Not queried"}}
        url = "https://nominatim.openstreetmap.org/search"
        params = {"q": name, "format": "json", "addressdetails": 1, "limit": 1}
        if countrycodes:
            params["countrycodes"] = countrycodes
        headers = {"User-Agent": "VerifyWise/1.0 (FYP project)"}
        try:
            r = requests.get(url, params=params, headers=headers, timeout=10)
            if r.status_code != 200:
                return {"found": False, "source_url": r.url, "summary": {"status": f"HTTP {r.status_code}"}}
            arr = r.json()
            if not arr:
                return {"found": False, "source_url": r.url, "summary": {"status": "Not found"}}
            top = arr[0]
            display_name = top.get("display_name")
            lat = top.get("lat")
            lon = top.get("lon")

            if lat and lon:
                friendly_url = f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=18/{lat}/{lon}"
            else:
                friendly_url = "https://www.openstreetmap.org/search?query=" + requests.utils.quote(name)

            return {
                "found": True,
                "source_url": friendly_url,
                "summary": {"status": "Found", "display_name": display_name},
                "raw": top
            }
        except Exception as e:
            return {"found": False, "source_url": None, "summary": {"status": f"Error: {type(e).__name__}"}}

    def fetch_rdap(domain: str) -> Dict[str, Any]:
        if not domain:
            return {"found": False, "source_url": None, "summary": {"status": "Not queried"}}
        url = f"https://rdap.org/domain/{domain}"
        try:
            r = requests.get(url, timeout=10)
            if r.status_code != 200:
                return {"found": False, "source_url": url, "summary": {"status": f"HTTP {r.status_code}"}}
            data = r.json()
            created = None
            for ev in data.get("events") or []:
                if (ev.get("eventAction") or "").lower() in ["registration", "registered", "creation", "created"]:
                    created = ev.get("eventDate")
                    break
            return {"found": True, "source_url": url, "summary": {"status": "Found", "domain": domain, "created": created}, "raw": data}
        except Exception as e:
            return {"found": False, "source_url": url, "summary": {"status": f"Error: {type(e).__name__}"}}

    def domain_age_text_from_created(created_iso: Optional[str]) -> str:
        if not created_iso:
            return "Unknown"
        try:
            dt = datetime.fromisoformat(created_iso.replace("Z", "+00:00"))
            now = datetime.now(timezone.utc)
            days = (now - dt.astimezone(timezone.utc)).days
            years = days / 365.25
            if years >= 1:
                return f"{int(round(years))} years"
            months = days / 30.4
            if months >= 1:
                return f"{int(round(months))} months"
            return f"{max(days, 1)} days"
        except Exception:
            return "Unknown"

    def address_logic(gleif: Dict[str, Any], osm_my: Dict[str, Any], osm_global: Dict[str, Any]):
        gleif_addr = (gleif.get("summary") or {}).get("address") if gleif.get("found") else ""
        my_addr = (osm_my.get("summary") or {}).get("display_name") if osm_my.get("found") else ""
        ov_addr = (osm_global.get("summary") or {}).get("display_name") if osm_global.get("found") else ""
        if my_addr:
            selected, scope, source = my_addr, "MALAYSIA", "OpenStreetMap (MY)"
        elif gleif_addr:
            selected, scope, source = gleif_addr, "OVERSEAS", "GLEIF (LEI)"
        elif ov_addr:
            selected, scope, source = ov_addr, "OVERSEAS", "OpenStreetMap (Global)"
        else:
            selected, scope, source = "", "UNKNOWN", ""
        candidates = [x for x in [gleif_addr, my_addr, ov_addr] if x]
        if len(candidates) <= 1:
            consistency = "UNKNOWN"
        else:
            norm = [re.sub(r"\W+", "", x.lower()) for x in candidates]
            base = norm[0]
            consistency = "OK" if all((base in n or n in base) for n in norm[1:]) else "MISMATCH"
        return my_addr, ov_addr, selected, source, scope, consistency

    # ----------------------------
    # Updated realistic DSS scoring
    # ----------------------------
    def compute_legitimacy(name: str, gleif: Dict[str, Any], osm_my: Dict[str, Any], osm_global: Dict[str, Any],
                           openalex: Dict[str, Any], whois: Dict[str, Any], list_type: Optional[str]) -> Tuple[int, str, str, str]:
        any_found = any([
            gleif.get("found"),
            osm_my.get("found"),
            osm_global.get("found"),
            openalex.get("found"),
            whois.get("found")
        ])
        exists_status = "EXISTS" if any_found else "NOT_FOUND"

        # Fairer DSS score for real-world company checking.
        # Starts at 25 so large companies searched by name only do not look too risky.
        # Final score is capped from 8 to 96 to avoid unrealistic 0/100 or 100/100.
        score = 25

        if name:
            score += 10

        if gleif.get("found"):
            score += 20

        if osm_my.get("found"):
            score += 20
        elif osm_global.get("found"):
            score += 12

        if openalex.get("found"):
            score += 8

        if whois.get("found"):
            score += 12
            created = (whois.get("summary") or {}).get("created")
            age_text = domain_age_text_from_created(created)
            years, months, days = _parse_domain_age(age_text)

            if years is not None and years >= 3:
                score += 12
            elif years is not None and years >= 1:
                score += 8
            elif months is not None and months >= 6:
                score += 5
            elif months is not None and months < 6:
                score -= 4
            elif days is not None and days < 30:
                score -= 6

        strong_sources = 0
        if gleif.get("found"):
            strong_sources += 1
        if osm_my.get("found") or osm_global.get("found"):
            strong_sources += 1
        if openalex.get("found"):
            strong_sources += 1
        if whois.get("found"):
            strong_sources += 1

        # Prevent well-known/public companies from showing low score when user enters company name only.
        if exists_status == "EXISTS" and strong_sources >= 2:
            score = max(score, 72)

        if exists_status == "EXISTS" and strong_sources >= 3:
            score = max(score, 82)

        if list_type == "WHITELIST":
            score = max(score, 90)
            exists_status = "EXISTS"

        elif list_type == "BLACKLIST":
            score = 12

        if exists_status == "NOT_FOUND":
            score = min(score, 45)

        score = max(8, min(96, int(round(score))))

        if score >= 80:
            return score, "TRUSTED", "Likely Legitimate", exists_status
        if score >= 50:
            return score, "MEDIUM", "Needs Review", exists_status
        return score, "CRITICAL", "Potentially Risky", exists_status

    def google_search_links(company_display: str) -> List[Tuple[str, str]]:
        q = (company_display or "").strip()
        if not q:
            return []
        def g(query: str) -> str:
            return "https://www.google.com/search?q=" + requests.utils.quote(query)
        return [
            ("Official website search", g(f"{q} official website")),
            ("LinkedIn company page search", g(f"site:linkedin.com/company {q}")),
            ("Company report search", g(f"{q} quarterly report OR financial report pdf")),
        ]

    def review_platform_links(company_display: str) -> List[Tuple[str, str, str]]:
        q = (company_display or "").strip()
        if not q:
            return []
        def enc(x: str) -> str:
            return requests.utils.quote(x)
        return [
            ("Trustpilot", f"https://www.trustpilot.com/search?query={enc(q)}", "Open the platform to check public reviews."),
            ("Glassdoor", f"https://www.glassdoor.com/Search/results.htm?keyword={enc(q)}", "Open the platform to check employee reviews."),
            ("Indeed", f"https://www.indeed.com/companies/search?q={enc(q)}", "Open the platform to check employer feedback."),
            ("Sitejabber", f"https://www.sitejabber.com/search?q={enc(q)}", "Open the platform to check public feedback."),
        ]

    def _safe_json_loads(s: Optional[str]) -> Dict[str, Any]:
        if not s:
            return {}
        try:
            return json.loads(s)
        except Exception:
            return {}

    def build_auto_section(auto_verdict_type: str, key_points: List[str], evidence_found_sources: List[str], policy_match_line: str = "") -> Dict[str, Any]:
        evidence_line = "Evidence by source: " + (", ".join(evidence_found_sources) if evidence_found_sources else "-")
        if auto_verdict_type == "WHITELIST":
            return {"status_line": "Whitelisted (Trusted)", "summary": "The company shows strong legitimacy signals based on the available OSINT evidence.", "bullets_title": "Key indicators", "bullets": key_points, "match_line": policy_match_line, "evidence_line": evidence_line}
        if auto_verdict_type == "BLACKLIST":
            return {"status_line": "Blacklisted (Suspicious)", "summary": "The company shows high-risk signals. The jobseeker should avoid proceeding until manual verification is completed.", "bullets_title": "Risk indicators", "bullets": key_points, "match_line": policy_match_line, "evidence_line": evidence_line}
        return {"status_line": "Watchlist (Needs Review)", "summary": "The available evidence is mixed or incomplete. The jobseeker should manually verify the company before proceeding.", "bullets_title": "Review notes", "bullets": key_points or ["Not enough evidence to classify confidently."], "match_line": policy_match_line, "evidence_line": evidence_line}

    def compute_confidence(total_score: int, evidence_found_count: int, mismatch: bool) -> str:
        if total_score >= 80 and evidence_found_count >= 2:
            return "High"
        if total_score >= 60 and evidence_found_count >= 2:
            return "Medium"
        if mismatch and total_score < 70:
            return "Low"
        if total_score >= 50:
            return "Medium"
        return "Low"

    # CALCULATION OF SCORE BREAKDOWN DISPLAY
    def build_score_breakdown(ver_row: sqlite3.Row, evidence_found: List[str]) -> Dict[str, Any]:
        score_total = int(ver_row["legitimacy_score"] or 0)
        company_pts = 10 if (ver_row["company_name"] or ver_row["query_raw"]) else 0
        found_count = len([x for x in evidence_found if x in ["GLEIF", "WHOIS", "OpenAlex", "OSM"]])
        public_source_pts = 25 if found_count >= 3 else 18 if found_count == 2 else 10 if found_count == 1 else 0
        address_pts = 15 if ver_row["address_selected"] and ver_row["address_scope"] == "MALAYSIA" else 10 if ver_row["address_selected"] else 0
        registry_pts = (12 if "GLEIF" in evidence_found else 0) + (6 if "OpenAlex" in evidence_found else 0)
        domain_pts = 8 if (ver_row["domain"] or "WHOIS" in evidence_found) else 0
        da = (ver_row["domain_age_text"] or "").lower()
        if "year" in da:
            try:
                y = int(re.findall(r"\d+", da)[0])
                domain_pts += 12 if y >= 3 else 8
            except Exception:
                pass
        elif "month" in da:
            try:
                m = int(re.findall(r"\d+", da)[0])
                domain_pts += 5 if m >= 6 else 2
            except Exception:
                pass
        manual_signal_pts = 0
        manual_signal_pts += 8 if ver_row["website_url"] else 3
        manual_signal_pts += 8 if ver_row["linkedin_url"] else 3
        rows = [
            {"label": "Company identity detected", "points": f"+{company_pts}"},
            {"label": "Public source evidence found", "points": f"+{public_source_pts}"},
            {"label": "Address evidence detected", "points": f"+{address_pts}"},
            {"label": "Registry / institution evidence", "points": f"+{registry_pts}"},
            {"label": "Domain / website signal", "points": f"+{domain_pts}"},
            {"label": "Manual verification links available", "points": f"+{manual_signal_pts}"},
        ]
        confidence = compute_confidence(score_total, len(evidence_found), ver_row["address_consistency"] == "MISMATCH")
        return {"total": score_total, "confidence": confidence, "rows": rows}

    def build_evidence_panels(db, verification_id: int, ver_row: sqlite3.Row) -> List[Dict[str, Any]]:
        rows = db.execute("""
            SELECT source_name, success, summary_json, source_url
            FROM osint_results
            WHERE verification_id=? AND source_name IN ('GLEIF (LEI)','WHOIS','OpenAlex','OpenStreetMap (MY)','OpenStreetMap (Global)')
            ORDER BY CASE source_name
              WHEN 'GLEIF (LEI)' THEN 1 WHEN 'WHOIS' THEN 2 WHEN 'OpenAlex' THEN 3
              WHEN 'OpenStreetMap (MY)' THEN 4 WHEN 'OpenStreetMap (Global)' THEN 5 ELSE 99 END;
        """, (verification_id,)).fetchall()
        panels = [
            {"name": "LinkedIn", "found": bool(ver_row["linkedin_url"]), "url": ver_row["linkedin_url"] or None, "items": [{"k": "Company page", "v": ver_row["linkedin_url"] or "Manual search available"}, {"k": "Purpose", "v": "Manual profile review"}]},
            {"name": "Website", "found": bool(ver_row["website_url"]), "url": ver_row["website_url"] or None, "items": [{"k": "Website URL", "v": ver_row["website_url"] or "Manual search available"}, {"k": "Purpose", "v": "Manual website review"}]},
        ]
        for r in rows:
            name = r["source_name"]
            found = int(r["success"]) == 1
            meta = _safe_json_loads(r["summary_json"])
            items = []
            if name == "WHOIS":
                items = [{"k": "Domain", "v": ver_row["domain"] or "-"}, {"k": "Created", "v": meta.get("created") or "Unknown"}, {"k": "Domain Age", "v": ver_row["domain_age_text"] or "Unknown"}]
            elif name == "GLEIF (LEI)":
                items = [{"k": "Legal name", "v": meta.get("legal_name") or "-"}, {"k": "Registration status", "v": meta.get("registration_status") or "-"}, {"k": "Legal address", "v": meta.get("address") or "-"}]
            elif name == "OpenAlex":
                items = [{"k": "Matched name", "v": meta.get("name") or "-"}, {"k": "Status", "v": meta.get("status") or "-"}]
            elif name.startswith("OpenStreetMap"):
                items = [{"k": "Display name", "v": meta.get("display_name") or "-"}, {"k": "Scope", "v": "Malaysia" if name == "OpenStreetMap (MY)" else "Global"}]
            panels.append({"name": name, "found": found, "url": r["source_url"], "items": items})
        return panels

    # ----------------------------
    # Routes
    # ----------------------------
    @app.route("/")
    def index():
        return redirect(url_for("dashboard" if current_user.is_authenticated else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            new_captcha()
            return render_template("register.html", captcha_q=session.get("captcha_q"), csrf_token=session["csrf_token"])
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        password2 = request.form.get("password2") or ""
        captcha = request.form.get("captcha") or ""
        csrf = request.form.get("csrf_token") or ""
        if not validate_csrf(csrf):
            flash("Invalid CSRF token.", "danger")
            return redirect(url_for("register"))
        if not is_valid_email(email):
            flash("Please enter a valid email.", "danger")
            new_captcha()
            return render_template("register.html", captcha_q=session.get("captcha_q"), csrf_token=session["csrf_token"])
        if not strong_password(password):
            flash("Password must be at least 8 characters.", "danger")
            new_captcha()
            return render_template("register.html", captcha_q=session.get("captcha_q"), csrf_token=session["csrf_token"])
        if password != password2:
            flash("Passwords do not match.", "danger")
            new_captcha()
            return render_template("register.html", captcha_q=session.get("captcha_q"), csrf_token=session["csrf_token"])
        if not verify_captcha(captcha):
            flash("CAPTCHA is incorrect. Please enter it exactly as shown.", "danger")
            new_captcha()
            return render_template("register.html", captcha_q=session.get("captcha_q"), csrf_token=session["csrf_token"])
        db = get_db()
        if User.get_by_email(email):
            flash("Email already registered. Please login.", "warning")
            return redirect(url_for("login"))
        db.execute("INSERT INTO users (email, password_hash, created_at) VALUES (?,?,?)", (email, generate_password_hash(password), datetime.utcnow().isoformat()))
        db.commit()
        flash("Registration successful. Please login.", "success")
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            new_captcha()
            return render_template("login.html", captcha_q=session.get("captcha_q"), csrf_token=session["csrf_token"])
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        captcha = request.form.get("captcha") or ""
        remember = request.form.get("remember") == "on"
        csrf = request.form.get("csrf_token") or ""
        if not validate_csrf(csrf):
            flash("Invalid CSRF token.", "danger")
            return redirect(url_for("login"))
        if not verify_captcha(captcha):
            flash("CAPTCHA is incorrect. Please enter it exactly as shown.", "danger")
            new_captcha()
            return render_template("login.html", captcha_q=session.get("captcha_q"), csrf_token=session["csrf_token"])
        row = User.get_by_email(email)
        if not row or not check_password_hash(row["password_hash"], password):
            flash("Invalid email or password.", "danger")
            new_captcha()
            return render_template("login.html", captcha_q=session.get("captcha_q"), csrf_token=session["csrf_token"])
        user = User(row["id"], row["email"])
        session.permanent = True
        login_user(user, remember=remember)
        flash("Logged in successfully.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        db = get_db()
        rows = db.execute("""
            SELECT id, query_raw, COALESCE(status, 'MEDIUM') AS status,
                   COALESCE(legitimacy_score, 50) AS final_score,
                   COALESCE(verdict, 'Needs Review') AS verdict, created_at
            FROM verifications WHERE user_id=? ORDER BY id DESC LIMIT 10
        """, (int(current_user.id),)).fetchall()
        history = []
        for r in rows:
            score = r["final_score"] if r["final_score"] is not None else 50
            confidence = 90 if score >= 80 else 65 if score >= 50 else 35
            history.append({"id": r["id"], "query_raw": r["query_raw"], "status": r["status"], "final_score": score, "confidence": confidence, "verdict": r["verdict"], "created_at": r["created_at"]})
        return render_template("dashboard.html", email=current_user.email, history=history, csrf_token=session["csrf_token"])

    @app.route("/verify", methods=["POST"])
    @login_required
    def verify():
        csrf = request.form.get("csrf_token") or ""
        if not validate_csrf(csrf):
            flash("Invalid CSRF token.", "danger")
            return redirect(url_for("dashboard"))
        q = request.form.get("query") or ""
        parsed = parse_search_input(q)
        company_name = parsed["company_name"]
        linkedin_url = parsed["linkedin_url"]
        google_url = parsed["google_url"]
        website_url = parsed["website_url"]
        company_display = company_name or (q.strip() or "N/A")
        company_for_osint = company_name or company_display
        domain = extract_domain_from_url(website_url) if website_url else ""
        phone = ""
        query_raw = parsed["raw"] or "N/A"
        query_norm = f"{company_name}|{linkedin_url}|{google_url}|{website_url}"
        now = datetime.utcnow().isoformat()
        db = get_db()
        list_type, list_reason, matched_on, matched_value = check_lists(company_name, linkedin_url, google_url, website_url, domain, phone)
        gleif = fetch_gleif(company_for_osint)
        osm_my = fetch_osm(company_for_osint, countrycodes="my")
        osm_global = fetch_osm(company_for_osint, countrycodes=None)
        openalex = fetch_openalex(company_for_osint)
        whois = fetch_rdap(domain) if domain else {"found": False, "source_url": None, "summary": {"status": "Not queried"}}
        addr_my, addr_ov, addr_sel, addr_source, addr_scope, addr_consistency = address_logic(gleif, osm_my, osm_global)
        created_iso = (whois.get("summary") or {}).get("created") if whois.get("found") else None
        domain_age_text = domain_age_text_from_created(created_iso) if domain else "Unknown"
        official_website_status = "Found" if website_url else "Search Link"
        linkedin_status = "Active" if linkedin_url else "Search Link"
        financial_report_status = "Search Link"
        legitimacy, status, verdict, exists_status = compute_legitimacy(company_for_osint, gleif, osm_my, osm_global, openalex, whois, list_type)
        auto_type, auto_reason, auto_on, auto_val = auto_classify_list(current_list_type=list_type, company_name=company_for_osint, domain=domain, website_url=website_url, linkedin_url=linkedin_url, domain_age_text=domain_age_text, address_consistency=addr_consistency, legitimacy_score=legitimacy, exists_status=exists_status, created_by_user_id=int(current_user.id))
        if auto_type:
            list_type = auto_type
            list_reason = auto_reason
            matched_on = auto_on
            matched_value = auto_val
            legitimacy, status, verdict, exists_status = compute_legitimacy(company_for_osint, gleif, osm_my, osm_global, openalex, whois, list_type)
        ssm_link = "https://www.ssm.com.my"
        pdrm_link = "https://semakmule.rmp.gov.my"
        cols = ["user_id", "query_raw", "query_normalized", "created_at", "status", "legitimacy_score", "verdict", "company_name", "exists_status", "address_my", "address_overseas", "address_selected", "address_source", "address_scope", "address_consistency", "phone", "website_url", "linkedin_url", "domain", "domain_age_text", "financial_report_status", "official_website_status", "linkedin_status", "ssm_link", "pdrm_link"]
        vals = (int(current_user.id), query_raw, query_norm, now, status, legitimacy, verdict, company_for_osint, exists_status, addr_my, addr_ov, addr_sel, addr_source, addr_scope, addr_consistency, phone, website_url, linkedin_url, domain, domain_age_text, financial_report_status, official_website_status, linkedin_status, ssm_link, pdrm_link)
        ver_id = db.execute(f"INSERT INTO verifications ({', '.join(cols)}) VALUES ({', '.join(['?'] * len(vals))})", vals).lastrowid

        def save_source(source_name: str, data: Dict[str, Any]):
            db.execute("""
                INSERT INTO osint_results (verification_id, source_name, fetched_at, success, raw_json, summary_json, source_url)
                VALUES (?,?,?,?,?,?,?)
            """, (ver_id, source_name, now, 1 if data.get("found") else 0, json.dumps(data.get("raw")) if data.get("raw") is not None else None, json.dumps(data.get("summary")) if data.get("summary") is not None else None, data.get("source_url")))

        save_source("GLEIF (LEI)", gleif)
        save_source("WHOIS", whois)
        save_source("OpenAlex", openalex)
        save_source("OpenStreetMap (MY)", osm_my)
        save_source("OpenStreetMap (Global)", osm_global)

        if list_type:
            db.execute("""
                INSERT INTO osint_results (verification_id, source_name, fetched_at, success, raw_json, summary_json, source_url)
                VALUES (?,?,?,?,?,?,?)
            """, (ver_id, "Whitelist/Blacklist", now, 1, json.dumps({"list_type": list_type, "reason": list_reason, "matched_on": matched_on, "matched_value": matched_value}), json.dumps({"status": "Matched", "list_type": list_type}), None))
        else:
            db.execute("""
                INSERT INTO osint_results (verification_id, source_name, fetched_at, success, raw_json, summary_json, source_url)
                VALUES (?,?,?,?,?,?,?)
            """, (ver_id, "Whitelist/Blacklist", now, 0, None, json.dumps({"status": "No match"}), None))

        for title, link in google_search_links(company_display):
            db.execute("""
                INSERT INTO osint_results (verification_id, source_name, fetched_at, success, raw_json, summary_json, source_url)
                VALUES (?,?,?,?,?,?,?)
            """, (ver_id, "Google Search", now, 1, None, json.dumps({"title": title, "preview": "Open Google result for manual checking."}), link))

        for platform, link, preview in review_platform_links(company_display):
            db.execute("""
                INSERT INTO osint_results (verification_id, source_name, fetched_at, success, raw_json, summary_json, source_url)
                VALUES (?,?,?,?,?,?,?)
            """, (ver_id, "Reviews", now, 1, None, json.dumps({"platform": platform, "preview": preview}), link))

        db.commit()
        return redirect(url_for("result", verification_id=ver_id))

    @app.route("/result/<int:verification_id>")
    @login_required
    def result(verification_id: int):
        db = get_db()
        ver = db.execute("SELECT * FROM verifications WHERE id=? AND user_id=?", (verification_id, int(current_user.id))).fetchone()
        if not ver:
            flash("Result not found.", "danger")
            return redirect(url_for("dashboard"))

        google_links_rows = db.execute("SELECT summary_json, source_url FROM osint_results WHERE verification_id=? AND source_name='Google Search' ORDER BY id ASC", (verification_id,)).fetchall()
        google_links = []
        for r in google_links_rows:
            meta = _safe_json_loads(r["summary_json"])
            google_links.append({"title": meta.get("title") or "Google Search", "preview": meta.get("preview") or "", "url": r["source_url"]})

        review_rows = db.execute("SELECT summary_json, source_url FROM osint_results WHERE verification_id=? AND source_name='Reviews' ORDER BY id ASC", (verification_id,)).fetchall()
        reviews = []
        for r in review_rows:
            meta = _safe_json_loads(r["summary_json"])
            platform = meta.get("platform") or "Review Platform"
            if platform == "ScamAdviser":
                continue
            reviews.append({"platform": platform, "preview": meta.get("preview") or "Open platform for manual review.", "url": r["source_url"]})

        wl = db.execute("SELECT success, raw_json FROM osint_results WHERE verification_id=? AND source_name='Whitelist/Blacklist' ORDER BY id DESC LIMIT 1", (verification_id,)).fetchone()
        policy_list_type = matched_on = matched_value = None
        if wl and int(wl["success"]) == 1 and wl["raw_json"]:
            obj = _safe_json_loads(wl["raw_json"])
            policy_list_type = obj.get("list_type")
            matched_on = obj.get("matched_on")
            matched_value = obj.get("matched_value")

        policy_match_line = f"Policy match: {matched_on} = {matched_value}" if policy_list_type in ("WHITELIST", "BLACKLIST") and matched_on and matched_value else ""

        evidence_found = []
        found_sources_rows = db.execute("""
            SELECT DISTINCT source_name FROM osint_results
            WHERE verification_id=? AND source_name IN ('GLEIF (LEI)','WHOIS','OpenAlex','OpenStreetMap (MY)','OpenStreetMap (Global)') AND success=1
        """, (verification_id,)).fetchall()

        source_map = {"GLEIF (LEI)": "GLEIF", "WHOIS": "WHOIS", "OpenAlex": "OpenAlex", "OpenStreetMap (MY)": "OSM", "OpenStreetMap (Global)": "OSM"}
        for r in found_sources_rows:
            nice = source_map.get(r["source_name"], r["source_name"])
            if nice not in evidence_found:
                evidence_found.append(nice)

        if ver["linkedin_url"] and "LinkedIn" not in evidence_found:
            evidence_found.append("LinkedIn")
        if google_links and "Google Search" not in evidence_found:
            evidence_found.append("Google Search")
        if any(rv.get("platform") == "Glassdoor" for rv in reviews) and "Glassdoor" not in evidence_found:
            evidence_found.append("Glassdoor")

        key_points = []
        key_points.append("Official website found" if ver["website_url"] else "Official website was not provided or detected")
        key_points.append("LinkedIn company page found" if ver["linkedin_url"] else "LinkedIn company page was not provided or detected")

        da = ver["domain_age_text"] or "Unknown"
        if "years" in da:
            try:
                years = int(re.findall(r"\d+", da)[0])
                key_points.append("Domain age is more than 3 years" if years >= 3 else "Domain age is less than or equal to 3 years")
            except Exception:
                key_points.append("Domain age is unknown")
        elif "months" in da:
            try:
                months = int(re.findall(r"\d+", da)[0])
                key_points.append("Domain appears very new" if months < 6 else "Domain age detected in months")
            except Exception:
                key_points.append("Domain age is unknown")
        else:
            key_points.append("Domain age is unknown")

        if ver["address_consistency"] == "OK":
            key_points.append("Company details are consistent across detected sources")
        elif ver["address_consistency"] == "MISMATCH":
            key_points.append("Company details show mismatch across detected sources")
        else:
            key_points.append("Data consistency could not be confirmed")

        if policy_list_type == "WHITELIST":
            auto_type = "WHITELIST"
        elif policy_list_type == "BLACKLIST":
            auto_type = "BLACKLIST"
        else:
            s = int(ver["legitimacy_score"] or 0)
            auto_type = "WHITELIST" if s >= 80 else "BLACKLIST" if s < 50 else "WATCHLIST"

        auto_section = build_auto_section(auto_type, key_points, evidence_found, policy_match_line)
        auto_badge = {"text": "TRUSTED", "icon": "", "class": "trusted"} if auto_type == "WHITELIST" else {"text": "RISKY", "icon": "", "class": "critical"} if auto_type == "BLACKLIST" else {"text": "NEEDS REVIEW", "icon": "", "class": "medium"}
        evidence_panels = build_evidence_panels(db, verification_id, ver)
        score_breakdown = build_score_breakdown(ver, evidence_found)

        return render_template("result.html", ver=ver, google_links=google_links, reviews=reviews, auto_badge=auto_badge, auto_section=auto_section, evidence_panels=evidence_panels, score_breakdown=score_breakdown)

    @app.route("/result/<int:verification_id>/pdf")
    @login_required
    def result_pdf(verification_id: int):
        db = get_db()
        ver = db.execute("SELECT * FROM verifications WHERE id=? AND user_id=?", (verification_id, int(current_user.id))).fetchone()
        if not ver:
            flash("Result not found.", "danger")
            return redirect(url_for("dashboard"))

        sources = db.execute("""
            SELECT source_name, MAX(success) as success FROM osint_results
            WHERE verification_id=? AND source_name IN ('GLEIF (LEI)','WHOIS','OpenAlex','OpenStreetMap (MY)','OpenStreetMap (Global)')
            GROUP BY source_name ORDER BY source_name ASC
        """, (verification_id,)).fetchall()

        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pdf")
        pdf_path = tmp.name
        tmp.close()

        c = canvas.Canvas(pdf_path, pagesize=A4)
        width, height = A4

        navy = (22/255, 31/255, 55/255)
        muted = (100/255, 116/255, 139/255)
        light_bg = (248/255, 250/255, 252/255)
        border = (226/255, 232/255, 240/255)
        green = (16/255, 185/255, 129/255)
        amber = (245/255, 158/255, 11/255)
        red = (220/255, 38/255, 38/255)

        def draw_card(x, y_top, w, h):
            c.setStrokeColorRGB(*border)
            c.setFillColorRGB(1, 1, 1)
            c.roundRect(x, y_top - h, w, h, 14, fill=1, stroke=1)

        def draw_text(text, x, y_pos, size=10, bold=False, color=navy):
            c.setFont("Helvetica-Bold" if bold else "Helvetica", size)
            c.setFillColorRGB(*color)
            c.drawString(x, y_pos, str(text or ""))

        def wrap_text(text, x, y_pos, max_chars=80, size=9, color=muted, line_gap=12):
            text = str(text or "-")
            words, lines, current = text.split(), [], ""
            for word in words:
                if len((current + " " + word).strip()) <= max_chars:
                    current = (current + " " + word).strip()
                else:
                    if current:
                        lines.append(current)
                    current = word
            if current:
                lines.append(current)
            for line in lines:
                draw_text(line, x, y_pos, size=size, color=color)
                y_pos -= line_gap
            return y_pos

        c.setFillColorRGB(22/255, 31/255, 55/255)
        c.roundRect(35, height - 120, width - 70, 85, 18, fill=1, stroke=0)
        draw_text("VerifyWise", 55, height - 70, size=22, bold=True, color=(1, 1, 1))
        draw_text("Company Verification Report", 55, height - 92, size=11, color=(220/255, 226/255, 236/255))
        draw_text(f"Report ID: VW-{verification_id}", width - 180, height - 70, size=10, bold=True, color=(1, 1, 1))
        draw_text(f"Checked: {ver['created_at']}", width - 180, height - 90, size=8.5, color=(220/255, 226/255, 236/255))

        y = height - 150
        score = int(ver["legitimacy_score"] or 0)
        status = ver["status"] or "MEDIUM"

        if status == "TRUSTED":
            status_color, status_label = green, "TRUSTED"
        elif status == "CRITICAL":
            status_color, status_label = red, "RISKY"
        else:
            status_color, status_label = amber, "NEEDS REVIEW"

        draw_card(35, y, width - 70, 125)
        draw_text("Verification Summary", 55, y - 28, size=14, bold=True)

        c.setFillColorRGB(*status_color)
        c.roundRect(55, y - 98, 105, 48, 12, fill=1, stroke=0)
        draw_text(f"{score}/100", 75, y - 78, size=20, bold=True, color=(1, 1, 1))
        draw_text("DSS Score", 78, y - 92, size=8, color=(1, 1, 1))

        c.setFillColorRGB(*light_bg)
        c.roundRect(180, y - 98, 135, 48, 12, fill=1, stroke=0)
        draw_text("Risk Level", 198, y - 72, size=8, color=muted)
        draw_text(status_label, 198, y - 90, size=12, bold=True, color=status_color)

        c.setFillColorRGB(*light_bg)
        c.roundRect(335, y - 98, width - 390, 48, 12, fill=1, stroke=0)
        draw_text("System Verdict", 353, y - 72, size=8, color=muted)
        draw_text(ver["verdict"] or "-", 353, y - 90, size=12, bold=True, color=navy)

        y -= 150

        draw_card(35, y, width - 70, 165)
        draw_text("Quick Overview", 55, y - 28, size=14, bold=True)

        left_x, right_x, row_y = 55, 310, y - 55
        overview = [
            ("Company Name", ver["company_name"] or ver["query_raw"] or "-"),
            ("Company Exists", ver["exists_status"] or "UNKNOWN"),
            ("Address Scope", ver["address_scope"] or "UNKNOWN"),
            ("Domain Age", ver["domain_age_text"] or "Unknown"),
            ("Domain", ver["domain"] or "-"),
            ("Risk Level", status_label)
        ]

        for i, (label, value) in enumerate(overview):
            x = left_x if i % 2 == 0 else right_x
            yy = row_y - ((i // 2) * 34)
            draw_text(label, x, yy, size=8, bold=True, color=muted)
            draw_text(value, x, yy - 14, size=10, bold=True, color=navy)

        addr = ver["address_selected"] or ver["address_my"] or ver["address_overseas"] or "Not available"
        draw_text("Detected Address", 55, y - 145, size=8, bold=True, color=muted)
        wrap_text(addr, 55, y - 160, max_chars=105, size=9, color=navy)

        y -= 190

        evidence_count = len(sources)
        evidence_card_height = 75 + (evidence_count * 24)

        draw_card(35, y, width - 70, evidence_card_height)
        draw_text("Evidence by Source", 55, y - 28, size=14, bold=True)

        table_y = y - 52
        c.setFillColorRGB(248/255, 250/255, 252/255)
        c.roundRect(55, table_y - 22, width - 110, 26, 8, fill=1, stroke=0)

        draw_text("Source", 70, table_y - 12, size=8, bold=True, color=muted)
        draw_text("Status", 360, table_y - 12, size=8, bold=True, color=muted)

        current_y = table_y - 45
        for s in sources:
            found = int(s["success"]) == 1
            status_text = "Found" if found else "Not Found"
            colour = green if found else red

            c.setStrokeColorRGB(238/255, 242/255, 247/255)
            c.line(55, current_y + 10, width - 55, current_y + 10)
            draw_text(s["source_name"], 70, current_y, size=10, color=navy)
            draw_text(status_text, 360, current_y, size=10, bold=True, color=colour)
            current_y -= 24

        y -= evidence_card_height + 25

        draw_card(35, y, width - 70, 95)
        draw_text("Official Manual Portals", 55, y - 28, size=14, bold=True)
        draw_text("SSM", 55, y - 55, size=8, bold=True, color=muted)
        draw_text(ver["ssm_link"] or "https://www.ssm.com.my", 95, y - 55, size=9, color=navy)
        draw_text("PDRM", 55, y - 75, size=8, bold=True, color=muted)
        draw_text(ver["pdrm_link"] or "https://semakmule.rmp.gov.my", 95, y - 75, size=9, color=navy)

        c.setFillColorRGB(*muted)
        c.setFont("Helvetica", 8)
        c.drawCentredString(width / 2, 28, "Generated by VerifyWise | OSINT Company Verification System | For decision-support only")

        c.save()
        return send_file(pdf_path, as_attachment=True, download_name=f"verifywise_result_{verification_id}.pdf")

    @app.route("/logout")
    @login_required
    def logout():
        logout_user()
        flash("Logged out.", "info")
        return redirect(url_for("login"))

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(debug=True, host="127.0.0.1", port=5000)
