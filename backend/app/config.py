from pathlib import Path
import os
from dotenv import dotenv_values, load_dotenv

ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = Path(__file__).resolve().parents[1]

# Load .env from project root first, then backend/.env if present
load_dotenv(ROOT_DIR / ".env")
load_dotenv(BACKEND_DIR / ".env")


def _normalize_secret(raw: str, env_name: str) -> str:
    val = (raw or "").strip().strip('"').strip("'").strip()
    if val.startswith(f"{env_name}="):
        val = val[len(env_name) + 1 :].strip().strip('"').strip("'").strip()
    if val.lower().startswith("bearer "):
        val = val[7:].strip()
    return val


def _read_env_key(name: str) -> str:
    env_val = _normalize_secret(os.getenv(name, ""), name)
    if env_val:
        return env_val
    for env_path in (ROOT_DIR / ".env", BACKEND_DIR / ".env"):
        if env_path.exists():
            vals = dotenv_values(env_path)
            val = _normalize_secret(str(vals.get(name) or ""), name)
            if val:
                return val
    return ""


class Settings:
    APP_NAME: str = "CyberSentry AI"
    APP_TAGLINE: str = "Intelligence. Investigation. Protection."
    VERSION: str = "1.0.0"

    TINYFISH_BASE_URL: str = os.getenv("TINYFISH_BASE_URL", "https://agent.tinyfish.ai").rstrip("/")
    TINYFISH_RUN_ENDPOINT: str = "/v1/automation/run"
    TINYFISH_TIMEOUT_SECONDS: float = float(
        os.getenv("TINYFISH_TIMEOUT_SECONDS", "48" if os.getenv("VERCEL") else "120")
    )

    @property
    def tinyfish_api_key(self) -> str:
        return _read_env_key("TINYFISH_API_KEY")

    @property
    def gemini_api_key(self) -> str:
        return _read_env_key("GEMINI_API_KEY")

    # Vercel serverless functions have a read-only bundle directory; only /tmp is writable.
    DATABASE_PATH: Path = Path(
        os.getenv(
            "DATABASE_PATH",
            "/tmp/cybersentry.db" if os.getenv("VERCEL") else str(BACKEND_DIR / "cybersentry.db"),
        )
    )

    INTELLIGENCE_SOURCES = [
        {
            "id": "cisa_kev",
            "name": "CISA Known Exploited Vulnerabilities",
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "category": "Exploited Vulnerabilities",
            "default_selected": True,
        },
        {
            "id": "nvd",
            "name": "NIST NVD",
            "url": "https://nvd.nist.gov/vuln/search",
            "category": "Vulnerability Database",
            "default_selected": True,
        },
        {
            "id": "thehackernews",
            "name": "The Hacker News",
            "url": "https://thehackernews.com/",
            "category": "Cybersecurity News & Advisories",
            "default_selected": True,
        },
        {
            "id": "microsoft_security",
            "name": "Microsoft Security Blog",
            "url": "https://www.microsoft.com/en-us/security/blog/",
            "category": "Vendor Threat Research",
            "default_selected": False,
        },
        {
            "id": "google_cti",
            "name": "Google Cloud Threat Intelligence",
            "url": "https://cloud.google.com/blog/topics/threat-intelligence",
            "category": "Threat Intelligence",
            "default_selected": False,
        },
        {
            "id": "mitre_attack",
            "name": "MITRE ATT&CK",
            "url": "https://attack.mitre.org/",
            "category": "Adversary TTPs",
            "default_selected": False,
        },
        {
            "id": "alienvault_otx",
            "name": "AlienVault OTX",
            "url": "https://otx.alienvault.com/",
            "category": "Threat Exchange / IOCs",
            "default_selected": False,
        },
        {
            "id": "urlhaus",
            "name": "URLhaus",
            "url": "https://urlhaus.abuse.ch/",
            "category": "Malicious URL Feed",
            "default_selected": False,
        },
    ]


settings = Settings()
