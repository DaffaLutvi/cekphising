import html
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import pandas as pd
import streamlit as st

from features import FEATURES, extract


st.set_page_config(
    page_title="Deteksi Phishing URL · Demo Seminar",
    page_icon="🛡️",
    layout="centered",
    initial_sidebar_state="collapsed",
)

PRESET_URLS = [
    (
        "Contoh Aman",
        "https://www.google.com/",
    ),
    (
        "Contoh Beda Model",
        "https://github.com/streamlit/streamlit",
    ),
    (
        "Contoh Phishing",
        "http://192.168.10.45/banking//signin/confirm.php?user=admin@verify",
    ),
]

FEATURE_META = {
    "NumDots": ("Karakter", "Jumlah tanda titik (.) pada seluruh URL"),
    "SubdomainLevel": ("Struktur", "Jumlah tingkat subdomain sebelum domain utama"),
    "PathLevel": ("Struktur", "Kedalaman segmen path (jumlah tanda /)"),
    "UrlLength": ("Panjang", "Total panjang karakter URL"),
    "NumDash": ("Karakter", "Jumlah tanda hubung (-) pada seluruh URL"),
    "NumDashInHostname": ("Karakter", "Jumlah tanda hubung (-) pada hostname"),
    "AtSymbol": ("Biner", "Keberadaan simbol @ yang dapat mengaburkan domain"),
    "TildeSymbol": ("Biner", "Keberadaan simbol ~ pada URL"),
    "NumUnderscore": ("Karakter", "Jumlah garis bawah (_) pada URL"),
    "NumPercent": ("Karakter", "Jumlah karakter encoding (%) pada URL"),
    "NumQueryComponents": ("Struktur", "Jumlah parameter query setelah tanda ?"),
    "NumAmpersand": ("Karakter", "Jumlah pemisah parameter (&) pada URL"),
    "NumHash": ("Karakter", "Jumlah penanda fragmen (#) pada URL"),
    "NumNumericChars": ("Karakter", "Total digit angka (0-9) pada URL"),
    "NoHttps": ("Biner", "Bernilai 1 jika protokol bukan HTTPS"),
    "IpAddress": ("Biner", "Bernilai 1 jika hostname berupa alamat IPv4"),
    "HttpsInHostname": ("Biner", "Bernilai 1 jika kata 'https' disisipkan di hostname"),
    "HostnameLength": ("Panjang", "Panjang karakter hostname/domain"),
    "PathLength": ("Panjang", "Panjang karakter bagian path"),
    "QueryLength": ("Panjang", "Panjang karakter bagian query string"),
    "DoubleSlashInPath": ("Biner", "Bernilai 1 jika terdapat '//' di dalam path"),
    "NumSensitiveWords": ("Kata Kunci", "Jumlah kata sensitif (login, secure, banking, dll.)"),
}


def inject_styles():
    """Suntikkan CSS kustom agar antarmuka lebih modern, berlapis, dan ekspresif."""
    st.markdown(
        """
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=Space+Grotesk:wght@600;700&display=swap');

:root {
    --ink: #0F172A;
    --ink-muted: #475569;
    --ink-soft: #64748B;
    --surface: #FFFFFF;
    --surface-subtle: #F8FAFC;
    --border-soft: rgba(15, 23, 42, 0.09);
    --teal: #0E7C66;
    --teal-bright: #10B981;
    --crimson: #B91C1C;
    --amber: #B45309;
    --indigo: #2563EB;
}

.stApp {
    background-color: #F4F7F6;
    background-image:
        radial-gradient(circle at 8% 0%, rgba(14, 124, 102, 0.11) 0%, transparent 42%),
        radial-gradient(circle at 92% 4%, rgba(37, 99, 235, 0.08) 0%, transparent 38%),
        radial-gradient(circle at 50% 100%, rgba(16, 185, 129, 0.06) 0%, transparent 45%);
    color: var(--ink);
    font-family: "Plus Jakarta Sans", "Segoe UI", system-ui, sans-serif;
}

.block-container {
    max-width: 920px;
    padding-top: 1.75rem;
    padding-bottom: 3rem;
}

h1, h2, h3, h4 {
    font-family: "Space Grotesk", "Plus Jakarta Sans", "Segoe UI", sans-serif;
    letter-spacing: -0.025em;
    color: var(--ink);
}

/* Hero Banner */
.hero-banner {
    position: relative;
    overflow: hidden;
    border-radius: 20px;
    padding: 2rem 2.1rem 1.75rem;
    margin-bottom: 1.5rem;
    color: #F8FAFC;
    background: linear-gradient(135deg, #0F172A 0%, #113A3B 54%, #0E7C66 100%);
    box-shadow: 0 20px 42px -22px rgba(15, 23, 42, 0.55);
}

.hero-banner::before {
    content: "";
    position: absolute;
    inset: 0;
    background-image: radial-gradient(rgba(255, 255, 255, 0.12) 1px, transparent 1px);
    background-size: 20px 20px;
    opacity: 0.35;
    pointer-events: none;
}

.hero-content {
    position: relative;
    z-index: 1;
}

.hero-kicker {
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.32rem 0.78rem;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.12);
    border: 1px solid rgba(255, 255, 255, 0.2);
    font-size: 0.74rem;
    font-weight: 700;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: #A7F3D0;
    margin-bottom: 0.9rem;
}

.hero-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #34D399;
    box-shadow: 0 0 0 4px rgba(52, 211, 153, 0.24);
}

.hero-title {
    margin: 0 0 0.55rem;
    font-family: "Space Grotesk", "Plus Jakarta Sans", sans-serif;
    font-size: clamp(1.85rem, 4vw, 2.55rem);
    font-weight: 700;
    line-height: 1.12;
    color: #FFFFFF;
}

.hero-desc {
    margin: 0 0 1.25rem;
    max-width: 640px;
    font-size: 0.98rem;
    line-height: 1.55;
    color: rgba(241, 245, 249, 0.88);
}

.hero-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 0.6rem;
}

.hero-pill {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    padding: 0.42rem 0.82rem;
    border-radius: 10px;
    background: rgba(15, 23, 42, 0.38);
    border: 1px solid rgba(255, 255, 255, 0.14);
    font-size: 0.8rem;
    color: #E2E8F0;
}

.hero-pill strong {
    color: #FFFFFF;
    font-weight: 700;
}

/* Section Headers */
.section-head {
    display: flex;
    align-items: center;
    gap: 0.65rem;
    margin: 1.4rem 0 0.75rem;
}

.section-step {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 28px;
    height: 28px;
    padding: 0 0.45rem;
    border-radius: 8px;
    background: #E6F4F1;
    color: #0E7C66;
    font-family: "JetBrains Mono", monospace;
    font-size: 0.78rem;
    font-weight: 600;
}

.section-title {
    margin: 0;
    font-family: "Space Grotesk", "Plus Jakarta Sans", sans-serif;
    font-size: 1.18rem;
    font-weight: 700;
    color: var(--ink);
}

/* Input & Streamlit Widget Polish */
div[data-testid="stForm"] {
    background: var(--surface);
    border: 1px solid var(--border-soft);
    border-radius: 16px;
    padding: 1.25rem 1.35rem 1.15rem;
    box-shadow: 0 10px 28px -18px rgba(15, 23, 42, 0.22);
}

div[data-testid="stTextInput"] input {
    border-radius: 11px !important;
    border: 1.5px solid rgba(15, 23, 42, 0.14) !important;
    background: #F8FAFC !important;
    font-family: "JetBrains Mono", monospace !important;
    font-size: 0.9rem !important;
    padding: 0.65rem 0.85rem !important;
    transition: border-color 150ms ease, box-shadow 150ms ease;
}

div[data-testid="stTextInput"] input:focus {
    border-color: var(--teal) !important;
    background: #FFFFFF !important;
    box-shadow: 0 0 0 3px rgba(14, 124, 102, 0.14) !important;
}

div[data-testid="stFormSubmitButton"] button {
    border-radius: 11px !important;
    font-weight: 700 !important;
    letter-spacing: 0.01em;
    background: linear-gradient(135deg, #0E7C66 0%, #059669 100%) !important;
    border: none !important;
    box-shadow: 0 8px 18px -10px rgba(14, 124, 102, 0.75);
    transition: transform 150ms ease, box-shadow 150ms ease;
}

div[data-testid="stFormSubmitButton"] button:hover {
    transform: translateY(-1px);
    box-shadow: 0 12px 22px -10px rgba(14, 124, 102, 0.85);
}

div[data-testid="stButton"] button {
    border-radius: 999px !important;
    border: 1px solid rgba(15, 23, 42, 0.12) !important;
    background: #FFFFFF !important;
    color: var(--ink) !important;
    font-size: 0.82rem !important;
    font-weight: 600 !important;
    padding: 0.4rem 0.85rem !important;
    transition: all 150ms ease;
}

div[data-testid="stButton"] button:hover {
    border-color: var(--teal) !important;
    color: var(--teal) !important;
    background: #F0FDF9 !important;
}

.preset-label {
    margin: 0.75rem 0 0.45rem;
    font-size: 0.82rem;
    font-weight: 600;
    color: var(--ink-muted);
}

/* Verdict Card */
.verdict-card {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1.5rem;
    border-radius: 18px;
    padding: 1.55rem 1.75rem;
    margin-bottom: 1.15rem;
    color: #FFFFFF;
    animation: slideFadeIn 380ms ease-out both;
}

.verdict-card--risk {
    background: linear-gradient(135deg, #7F1D1D 0%, #B91C1C 58%, #DC2626 100%);
    box-shadow: 0 18px 36px -20px rgba(185, 28, 28, 0.72);
}

.verdict-card--safe {
    background: linear-gradient(135deg, #064E3B 0%, #0E7C66 58%, #059669 100%);
    box-shadow: 0 18px 36px -20px rgba(14, 124, 102, 0.7);
}

.verdict-main {
    flex: 1;
    min-width: 0;
}

.verdict-badges {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.5rem;
    margin-bottom: 0.7rem;
}

.verdict-kicker {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    padding: 0.25rem 0.65rem;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.16);
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
}

.verdict-agree {
    display: inline-flex;
    align-items: center;
    padding: 0.25rem 0.65rem;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 600;
}

.verdict-agree--same {
    background: rgba(255, 255, 255, 0.18);
    color: #FFFFFF;
}

.verdict-agree--diff {
    background: #FEF3C7;
    color: #92400E;
}

.verdict-title {
    margin: 0 0 0.4rem;
    font-family: "Space Grotesk", "Plus Jakarta Sans", sans-serif;
    font-size: clamp(1.55rem, 3.8vw, 2.25rem);
    font-weight: 700;
    line-height: 1.12;
    color: #FFFFFF;
}

.verdict-sub {
    margin: 0 0 0.85rem;
    font-size: 0.92rem;
    line-height: 1.48;
    color: rgba(255, 255, 255, 0.88);
}

.url-chip {
    display: block;
    padding: 0.55rem 0.8rem;
    border-radius: 10px;
    background: rgba(15, 23, 42, 0.28);
    border: 1px solid rgba(255, 255, 255, 0.18);
    font-family: "JetBrains Mono", monospace;
    font-size: 0.79rem;
    color: #F8FAFC;
    word-break: break-all;
}

.gauge-box {
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    background: rgba(15, 23, 42, 0.22);
    border: 1px solid rgba(255, 255, 255, 0.16);
    border-radius: 14px;
    padding: 0.85rem 1rem;
    min-width: 136px;
}

.gauge-label {
    margin-top: 0.35rem;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: rgba(255, 255, 255, 0.85);
}

/* URL Anatomy & Signals */
.panel-card {
    background: var(--surface);
    border: 1px solid var(--border-soft);
    border-radius: 16px;
    padding: 1.15rem 1.25rem;
    box-shadow: 0 8px 22px -18px rgba(15, 23, 42, 0.25);
    margin-bottom: 1rem;
}

.anatomy-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0.65rem;
    margin-bottom: 0.95rem;
}

.anatomy-item {
    background: var(--surface-subtle);
    border: 1px solid rgba(15, 23, 42, 0.07);
    border-radius: 11px;
    padding: 0.65rem 0.75rem;
    min-width: 0;
}

.anatomy-key {
    font-size: 0.7rem;
    font-weight: 700;
    letter-spacing: 0.07em;
    text-transform: uppercase;
    color: var(--ink-soft);
    margin-bottom: 0.22rem;
}

.anatomy-val {
    font-family: "JetBrains Mono", monospace;
    font-size: 0.82rem;
    font-weight: 600;
    color: var(--ink);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
}

.signals-title {
    font-size: 0.78rem;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--ink-soft);
    margin-bottom: 0.5rem;
}

.signals-wrap {
    display: flex;
    flex-wrap: wrap;
    gap: 0.45rem;
}

.sig-pill {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    padding: 0.34rem 0.7rem;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
}

.sig-pill--risk {
    background: #FEF2F2;
    color: #B91C1C;
    border: 1px solid #FECACA;
}

.sig-pill--warn {
    background: #FFFBEB;
    color: #B45309;
    border: 1px solid #FDE68A;
}

.sig-pill--safe {
    background: #ECFDF5;
    color: #047857;
    border: 1px solid #A7F3D0;
}

/* Model Comparison Cards */
.model-card {
    background: var(--surface);
    border: 1px solid var(--border-soft);
    border-radius: 16px;
    padding: 1.25rem 1.3rem;
    box-shadow: 0 12px 26px -20px rgba(15, 23, 42, 0.28);
    height: 100%;
    animation: slideFadeIn 420ms ease-out both;
}

.model-card--primary {
    border-top: 4px solid #0E7C66;
}

.model-card--secondary {
    border-top: 4px solid #2563EB;
}

.model-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem;
    margin-bottom: 0.6rem;
}

.model-role {
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--ink-soft);
}

.status-badge {
    display: inline-flex;
    align-items: center;
    padding: 0.22rem 0.62rem;
    border-radius: 999px;
    font-size: 0.73rem;
    font-weight: 700;
}

.status-badge--risk {
    background: #FEE2E2;
    color: #B91C1C;
}

.status-badge--safe {
    background: #D1FAE5;
    color: #047857;
}

.model-name {
    margin: 0 0 0.2rem;
    font-family: "Space Grotesk", "Plus Jakarta Sans", sans-serif;
    font-size: 1.28rem;
    font-weight: 700;
    color: var(--ink);
}

.model-desc {
    margin: 0 0 1rem;
    font-size: 0.83rem;
    color: var(--ink-muted);
}

.prob-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    margin-bottom: 0.4rem;
}

.prob-label {
    font-size: 0.8rem;
    font-weight: 600;
    color: var(--ink-muted);
}

.prob-val {
    font-family: "JetBrains Mono", monospace;
    font-size: 1.55rem;
    font-weight: 700;
    color: var(--ink);
}

.bar-track {
    width: 100%;
    height: 10px;
    border-radius: 999px;
    background: #E2E8F0;
    overflow: hidden;
    margin-bottom: 1rem;
}

.bar-fill {
    height: 100%;
    border-radius: 999px;
    transition: width 500ms ease-out;
}

.bar-fill--risk {
    background: linear-gradient(90deg, #F59E0B 0%, #DC2626 100%);
}

.bar-fill--safe {
    background: linear-gradient(90deg, #10B981 0%, #0E7C66 100%);
}

.bench-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.55rem;
    padding-top: 0.85rem;
    border-top: 1px dashed rgba(15, 23, 42, 0.12);
}

.bench-box {
    background: var(--surface-subtle);
    border-radius: 10px;
    padding: 0.5rem 0.65rem;
}

.bench-k {
    font-size: 0.7rem;
    color: var(--ink-soft);
    font-weight: 600;
}

.bench-v {
    font-family: "JetBrains Mono", monospace;
    font-size: 0.92rem;
    font-weight: 700;
    color: var(--ink);
}

/* Feature Highlight Grid */
.feat-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 0.6rem;
    margin-bottom: 0.75rem;
}

.feat-mini {
    background: var(--surface-subtle);
    border: 1px solid rgba(15, 23, 42, 0.08);
    border-radius: 11px;
    padding: 0.65rem 0.75rem;
}

.feat-mini--active {
    background: #FFFBEB;
    border-color: #FDE68A;
}

.feat-mini-name {
    font-family: "JetBrains Mono", monospace;
    font-size: 0.74rem;
    font-weight: 600;
    color: var(--ink-muted);
}

.feat-mini-val {
    font-family: "Space Grotesk", sans-serif;
    font-size: 1.2rem;
    font-weight: 700;
    color: var(--ink);
    margin: 0.1rem 0;
}

.feat-mini-desc {
    font-size: 0.74rem;
    line-height: 1.3;
    color: var(--ink-soft);
}

/* Footer Card */
.footer-card {
    margin-top: 1.75rem;
    background: rgba(255, 255, 255, 0.78);
    border: 1px solid var(--border-soft);
    border-radius: 14px;
    padding: 1rem 1.2rem;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 0.75rem;
    font-size: 0.82rem;
    color: var(--ink-muted);
}

@keyframes slideFadeIn {
    from {
        opacity: 0;
        transform: translateY(8px);
    }
    to {
        opacity: 1;
        transform: translateY(0);
    }
}

@media (max-width: 720px) {
    .verdict-card {
        flex-direction: column;
        align-items: stretch;
    }

    .anatomy-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .feat-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}

@media (max-width: 480px) {
    .hero-banner {
        padding: 1.4rem 1.2rem;
    }

    .feat-grid {
        grid-template-columns: 1fr;
    }
}

@media (prefers-reduced-motion: reduce) {
    .verdict-card, .model-card {
        animation: none;
    }
}
</style>
        """,
        unsafe_allow_html=True,
    )


@st.cache_resource
def load_artifacts():
    """Muat model dan metrik yang disediakan bersama aplikasi."""
    artifact_path = Path(__file__).parent / "model.joblib"
    return joblib.load(artifact_path)


def phishing_probability(model, feature_table):
    """Ambil probabilitas kelas phishing (label 1) sesuai urutan kelas model."""
    class_index = list(model.classes_).index(1)
    return float(model.predict_proba(feature_table)[0][class_index])


def apply_preset(preset_url: str):
    """Isi kolom input dengan URL contoh dan langsung jalankan analisis."""
    st.session_state["url_input"] = preset_url
    st.session_state["submitted_url"] = preset_url


def clear_analysis():
    """Kosongkan URL input dan hasil analisis saat ini."""
    st.session_state["url_input"] = ""
    st.session_state["submitted_url"] = ""


def render_section_header(step_label: str, title: str):
    """Tampilkan judul bagian bernomor dengan badge langkah yang konsisten."""
    st.markdown(
        f'<div class="section-head"><span class="section-step">{html.escape(step_label)}</span>'
        f'<h3 class="section-title">{html.escape(title)}</h3></div>',
        unsafe_allow_html=True,
    )


def build_gauge_svg(probability: float) -> str:
    """Bangun SVG cincin probabilitas untuk kartu kesimpulan utama."""
    pct = max(0.0, min(100.0, probability * 100.0))
    radius = 40
    circumference = 2 * 3.14159265 * radius
    offset = circumference * (1.0 - pct / 100.0)
    return (
        f'<svg width="104" height="104" viewBox="0 0 104 104" aria-label="Peluang phishing {pct:.1f}%">'
        f'<circle cx="52" cy="52" r="{radius}" fill="none" stroke="rgba(255,255,255,0.22)" stroke-width="9" />'
        f'<circle cx="52" cy="52" r="{radius}" fill="none" stroke="#FFFFFF" stroke-width="9" '
        f'stroke-linecap="round" stroke-dasharray="{circumference:.2f}" stroke-dashoffset="{offset:.2f}" '
        f'transform="rotate(-90 52 52)" />'
        f'<text x="52" y="57" text-anchor="middle" fill="#FFFFFF" font-family="JetBrains Mono, monospace" '
        f'font-size="18" font-weight="700">{pct:.1f}%</text>'
        f'</svg>'
    )


def build_risk_signals(feature_values: dict) -> list[tuple[str, str]]:
    """Identifikasi sinyal risiko menonjol dari 22 fitur URL untuk ditampilkan sebagai chip."""
    signals = []
    if feature_values["IpAddress"]:
        signals.append(("risk", "Menggunakan Alamat IP"))
    if feature_values["AtSymbol"]:
        signals.append(("risk", "Mengandung Simbol @"))
    if feature_values["DoubleSlashInPath"]:
        signals.append(("risk", "Double Slash (//) di Path"))
    if feature_values["HttpsInHostname"]:
        signals.append(("risk", "Kata 'https' di Hostname"))
    if feature_values["NumSensitiveWords"] > 0:
        signals.append(("risk", f"Kata Sensitif Terdeteksi ({feature_values['NumSensitiveWords']})"))
    if feature_values["NoHttps"]:
        signals.append(("warn", "Tidak Menggunakan HTTPS"))
    if feature_values["SubdomainLevel"] >= 2:
        signals.append(("warn", f"Subdomain Bertingkat ({feature_values['SubdomainLevel']})"))
    if feature_values["UrlLength"] >= 75:
        signals.append(("warn", f"URL Panjang ({feature_values['UrlLength']} kar.)"))
    if feature_values["NumDashInHostname"] >= 2:
        signals.append(("warn", f"Banyak Tanda Hubung di Hostname ({feature_values['NumDashInHostname']})"))
    if feature_values["TildeSymbol"]:
        signals.append(("warn", "Mengandung Simbol ~"))

    if not signals:
        signals.append(("safe", "Tidak ada sinyal anomali struktural mencolok"))
    return signals


def render_verdict_card(url: str, rf_pred: int, rf_prob: float, dt_pred: int):
    """Tampilkan kartu kesimpulan utama beserta cincin probabilitas."""
    is_risk = rf_pred == 1
    variant = "risk" if is_risk else "safe"
    title = "URL Ini Terindikasi Phishing" if is_risk else "URL Ini Tampak Aman"
    subtitle = (
        "Pola leksikal URL memiliki kemiripan kuat dengan karakteristik tautan phishing pada data latih."
        if is_risk
        else "Struktur leksikal URL cenderung normal dan tidak menunjukkan pola phishing yang dominan."
    )
    agree = rf_pred == dt_pred
    agree_cls = "same" if agree else "diff"
    agree_text = "Kedua model sepakat" if agree else "Kedua model berbeda"
    label_text = "Label 1" if is_risk else "Label 0"
    safe_url = html.escape(url, quote=True)
    gauge_svg = build_gauge_svg(rf_prob)

    st.markdown(
        f"""
<section class="verdict-card verdict-card--{variant}" role="status">
<div class="verdict-main">
<div class="verdict-badges">
<span class="verdict-kicker">Penilaian Utama · Random Forest · {label_text}</span>
<span class="verdict-agree verdict-agree--{agree_cls}">{agree_text}</span>
</div>
<h2 class="verdict-title">{title}</h2>
<p class="verdict-sub">{subtitle}</p>
<code class="url-chip">{safe_url}</code>
</div>
<div class="gauge-box">
{gauge_svg}
<span class="gauge-label">Peluang Phishing</span>
</div>
</section>
        """,
        unsafe_allow_html=True,
    )


def render_url_anatomy(url: str, feature_values: dict):
    """Tampilkan pemecahan komponen URL dan chip sinyal risiko yang aktif."""
    parsed = urlsplit(url)
    scheme = (parsed.scheme or "-").upper()
    hostname = parsed.hostname or "-"
    path = parsed.path if parsed.path else "/"
    query = f"?{parsed.query}" if parsed.query else "(tidak ada)"

    signals = build_risk_signals(feature_values)
    signal_html = "".join(
        f'<span class="sig-pill sig-pill--{level}">{html.escape(text)}</span>'
        for level, text in signals
    )

    st.markdown(
        f"""
<div class="panel-card">
<div class="anatomy-grid">
<div class="anatomy-item">
<div class="anatomy-key">Protokol</div>
<div class="anatomy-val" title="{html.escape(scheme, quote=True)}">{html.escape(scheme)}</div>
</div>
<div class="anatomy-item">
<div class="anatomy-key">Hostname</div>
<div class="anatomy-val" title="{html.escape(hostname, quote=True)}">{html.escape(hostname)}</div>
</div>
<div class="anatomy-item">
<div class="anatomy-key">Path</div>
<div class="anatomy-val" title="{html.escape(path, quote=True)}">{html.escape(path)}</div>
</div>
<div class="anatomy-item">
<div class="anatomy-key">Query</div>
<div class="anatomy-val" title="{html.escape(query, quote=True)}">{html.escape(query)}</div>
</div>
</div>
<div class="signals-title">Sinyal Struktural Terdeteksi</div>
<div class="signals-wrap">{signal_html}</div>
</div>
        """,
        unsafe_allow_html=True,
    )


def render_model_card(
    title: str,
    role: str,
    description: str,
    model,
    model_metrics: dict,
    feature_table: pd.DataFrame,
    accent_variant: str,
):
    """Tampilkan kartu perbandingan satu model lengkap dengan bar peluang dan metrik uji."""
    prediction = int(model.predict(feature_table)[0])
    probability = phishing_probability(model, feature_table)
    is_phishing = prediction == 1
    badge_cls = "risk" if is_phishing else "safe"
    badge_text = "PHISHING · Label 1" if is_phishing else "AMAN · Label 0"
    bar_width = max(3.0, min(100.0, probability * 100.0))

    st.markdown(
        f"""
<div class="model-card model-card--{accent_variant}">
<div class="model-top">
<span class="model-role">{html.escape(role)}</span>
<span class="status-badge status-badge--{badge_cls}">{badge_text}</span>
</div>
<h4 class="model-name">{html.escape(title)}</h4>
<p class="model-desc">{html.escape(description)}</p>
<div class="prob-row">
<span class="prob-label">Peluang Phishing</span>
<span class="prob-val">{probability:.2%}</span>
</div>
<div class="bar-track">
<div class="bar-fill bar-fill--{badge_cls}" style="width: {bar_width:.1f}%;"></div>
</div>
<div class="bench-grid">
<div class="bench-box">
<div class="bench-k">Akurasi Uji</div>
<div class="bench-v">{model_metrics['akurasi']:.2f}%</div>
</div>
<div class="bench-box">
<div class="bench-k">F1-Score Uji</div>
<div class="bench-v">{model_metrics['f1']:.2f}%</div>
</div>
</div>
</div>
        """,
        unsafe_allow_html=True,
    )
    return prediction, probability


def render_feature_highlights(feature_values: dict):
    """Tampilkan ringkasan visual fitur utama yang paling informatif."""
    spotlight_keys = [
        "UrlLength",
        "HostnameLength",
        "SubdomainLevel",
        "NumDots",
        "NumSensitiveWords",
        "NumNumericChars",
        "NoHttps",
        "IpAddress",
        "DoubleSlashInPath",
    ]
    cards = []
    for key in spotlight_keys:
        val = feature_values[key]
        _, desc = FEATURE_META[key]
        is_elevated = (
            (key in {"NoHttps", "IpAddress", "DoubleSlashInPath", "NumSensitiveWords"} and val > 0)
            or (key == "SubdomainLevel" and val >= 2)
            or (key == "UrlLength" and val >= 75)
        )
        active_cls = " feat-mini--active" if is_elevated else ""
        cards.append(
            f'<div class="feat-mini{active_cls}">'
            f'<div class="feat-mini-name">{html.escape(key)}</div>'
            f'<div class="feat-mini-val">{val}</div>'
            f'<div class="feat-mini-desc">{html.escape(desc)}</div>'
            f'</div>'
        )
    st.markdown(f'<div class="feat-grid">{"".join(cards)}</div>', unsafe_allow_html=True)


inject_styles()

artifacts = load_artifacts()
models = artifacts["models"]
metrics = artifacts["metrics"]

if "url_input" not in st.session_state:
    st.session_state["url_input"] = ""
if "submitted_url" not in st.session_state:
    st.session_state["submitted_url"] = ""

# Hero Header
st.markdown(
    f"""
<header class="hero-banner">
<div class="hero-content">
<div class="hero-kicker"><span class="hero-dot"></span>Demo Seminar · Analisis Berbasis URL</div>
<h1 class="hero-title">Pemeriksa URL Phishing</h1>
<p class="hero-desc">
Bandingkan penilaian <strong>Random Forest</strong> dan <strong>Decision Tree</strong> dari 22 fitur leksikal URL secara instan—aplikasi hanya membaca teks URL dan tidak membuka website.
</p>
<div class="hero-pills">
<span class="hero-pill"><strong>22</strong> Fitur Leksikal</span>
<span class="hero-pill">Random Forest · <strong>{metrics['rf']['akurasi']:.2f}%</strong></span>
<span class="hero-pill">Decision Tree · <strong>{metrics['dt']['akurasi']:.2f}%</strong></span>
</div>
</div>
</header>
    """,
    unsafe_allow_html=True,
)

# Section 01: Input & Uji Cepat
render_section_header("01", "Masukkan URL untuk Dianalisis")
with st.form("url_check_form"):
    url_input = st.text_input(
        "URL yang ingin diperiksa",
        key="url_input",
        placeholder="https://contoh.com/halaman",
        help="Masukkan URL lengkap yang diawali http:// atau https://.",
    )
    submitted = st.form_submit_button(
        "Analisis URL Sekarang",
        type="primary",
        use_container_width=True,
    )

if submitted:
    st.session_state["submitted_url"] = url_input.strip()

st.markdown('<p class="preset-label">Atau uji cepat menggunakan contoh URL:</p>', unsafe_allow_html=True)
preset_cols = st.columns([1.2, 1.45, 1.55, 0.8], gap="small")
for idx, (label, preset_url) in enumerate(PRESET_URLS):
    with preset_cols[idx]:
        st.button(
            label,
            key=f"preset_{idx}",
            on_click=apply_preset,
            args=(preset_url,),
            use_container_width=True,
        )
with preset_cols[3]:
    st.button(
        "Reset",
        key="reset_url",
        on_click=clear_analysis,
        use_container_width=True,
    )

active_url = st.session_state["submitted_url"]
if active_url:
    if not active_url.lower().startswith(("http://", "https://")):
        st.error("URL tidak valid. Awali URL dengan http:// atau https://.")
    else:
        # Pertahankan urutan fitur sebagaimana ditetapkan oleh features.py.
        feature_values = extract(active_url)
        feature_table = pd.DataFrame(
            [{feature: feature_values[feature] for feature in FEATURES}],
            columns=FEATURES,
        )

        rf_pred = int(models["rf"].predict(feature_table)[0])
        rf_prob = phishing_probability(models["rf"], feature_table)
        dt_pred = int(models["dt"].predict(feature_table)[0])

        render_section_header("02", "Kesimpulan Utama")
        render_verdict_card(active_url, rf_pred, rf_prob, dt_pred)

        render_section_header("03", "Anatomi URL & Sinyal Risiko")
        render_url_anatomy(active_url, feature_values)

        render_section_header("04", "Perbandingan Model")
        left_column, right_column = st.columns(2, gap="medium")
        with left_column:
            rf_result = render_model_card(
                "Random Forest",
                "PENILAIAN UTAMA",
                "Ensemble dari 100 pohon keputusan untuk prediksi yang lebih stabil.",
                models["rf"],
                metrics["rf"],
                feature_table,
                "primary",
            )
        with right_column:
            dt_result = render_model_card(
                "Decision Tree",
                "MODEL PEMBANDING",
                "Model pohon keputusan tunggal sebagai pembanding langsung.",
                models["dt"],
                metrics["dt"],
                feature_table,
                "secondary",
            )

        if rf_result[0] != dt_result[0]:
            st.warning(
                "Hasil kedua model berbeda. Gunakan penilaian ini sebagai indikasi awal, "
                "bukan kepastian mutlak."
            )

        with st.expander("05 · Eksplorasi 22 Fitur yang Dibaca dari URL", expanded=False):
            tab_highlights, tab_table = st.tabs(["Sorotan Fitur Utama", "Tabel Lengkap (22 Fitur)"])
            with tab_highlights:
                render_feature_highlights(feature_values)
            with tab_table:
                feature_rows = pd.DataFrame(
                    {
                        "Fitur": FEATURES,
                        "Kategori": [FEATURE_META[f][0] for f in FEATURES],
                        "Nilai": [feature_values[f] for f in FEATURES],
                        "Keterangan": [FEATURE_META[f][1] for f in FEATURES],
                    }
                )
                st.dataframe(
                    feature_rows,
                    hide_index=True,
                    use_container_width=True,
                )

# Footer informasi model & batasan
st.markdown(
    f"""
<footer class="footer-card">
<div>
<strong>Performa Uji:</strong> Random Forest {metrics['rf']['akurasi']:.2f}% (F1 {metrics['rf']['f1']:.2f}%) ·
Decision Tree {metrics['dt']['akurasi']:.2f}% (F1 {metrics['dt']['f1']:.2f}%)
</div>
<div>Dataset latih 2015 &amp; 2017 · Perkiraan berbasis teks URL, bukan jaminan keamanan.</div>
</footer>
    """,
    unsafe_allow_html=True,
)
