# ========================================================
# Import Libraries
# ========================================================

import streamlit as st
import joblib
import os
import re 
import pandas as pd
from urllib.parse import urlparse
from scipy.sparse import hstack, csr_matrix
from feature import extract_features

# Load Saved Model
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "..", "models")

model = joblib.load(os.path.join(MODEL_DIR, "phishing_model.pkl"))
vectorizer = joblib.load(os.path.join(MODEL_DIR, "vectorizer.pkl"))
label_encoder = joblib.load(os.path.join(MODEL_DIR, "label_encoder.pkl"))
scaler = joblib.load(os.path.join(MODEL_DIR, "scaler.pkl"))

# Streamlit Page Configuration
st.set_page_config(page_title="PhishGuard-AI",page_icon="🛡️",layout="centered")

st.markdown("""

<style>

/* Background */

.stApp{
    background:
    radial-gradient(circle at top,#1d4ed8 0%,#111827 35%,#020617 90%);}

/* Hide Streamlit Menu */

#MainMenu {visibility:hidden;}
footer {visibility:hidden;}
header {visibility:hidden;}

[data-testid="stSidebar"]{
    display:none;}

[data-testid="collapsedControl"]{
    display:none;}

/* Text */

h1,h2,h3,p,label{
    color:white;
}

/* Input */

.stTextInput input{
    background:#111827;
    color:white;
    border:2px solid #2563eb;
    border-radius:16px;
    height:65px;
    font-size:20px;
}
.stTextInput input:focus{
    border:2px solid #38bdf8;box-shadow:0 0 20px rgba(56,189,248,.8);
}
            
/* Button */

.stButton button{
    width:220px;
    height:60px;
    background:linear-gradient(90deg,#2563eb,#0ea5e9);
    color:white;
    border:none;
    border-radius:16px;
    font-size:20px;
    font-weight:700;
    box-shadow:0 0 20px rgba(37,99,235,.45);
    transition:.3s;
    display:block;
    margin:auto;
}

.stButton button:hover{background:linear-gradient(90deg,#1d4ed8,#0284c7);
        transform:translateY(-2px);
        box-shadow:0 0 25px rgba(14,165,233,.7);}

</style>

""", unsafe_allow_html=True)
TRUSTED_DOMAINS = [
    "google.com", "youtube.com", "github.com", "microsoft.com",
    "amazon.com", "apple.com", "facebook.com", "instagram.com",
    "linkedin.com", "twitter.com", "x.com", "wikipedia.org",
    "stackoverflow.com", "claude.ai", "openai.com", "streamlit.io",
    # Well-known safe developer, project and organisation sites. The public
    # training data labels many of their URLs as phishing by mistake, and the
    # ML model learns words like "python" or "mozilla" as phishing hints.
    # The verified list keeps these sites safe without changing the model.
    "python.org", "pypi.org", "mozilla.org", "w3.org", "gnu.org",
    "apache.org", "debian.org", "ubuntu.com", "kernel.org", "php.net",
    "perl.org", "ietf.org", "iana.org", "cpan.org", "nodejs.org",
    "npmjs.com", "golang.org", "rust-lang.org", "ruby-lang.org",
    "swift.org", "kotlinlang.org", "dart.dev", "flutter.dev",
    "react.dev", "angular.io", "vuejs.org", "jquery.com",
    "getbootstrap.com", "typescriptlang.org", "r-project.org",
    "drupal.org", "wordpress.org", "joomla.org", "docker.com",
    "cloudflare.com", "gitlab.com", "bitbucket.org", "atlassian.com",
    "slack.com", "discord.com", "anthropic.com",
    # Well-known news, media and company sites.
    "bbc.co.uk", "adobe.com", "ibm.com", "oracle.com", "intel.com",
    "nvidia.com", "samsung.com", "sony.com",
]

TRUSTED_SUFFIXES = (".gov.in", ".nic.in", ".ac.in", ".edu.in", ".res.in",
                    ".gov", ".edu", ".mil")
BRANDS = ["paypal", "google", "facebook", "microsoft", "amazon", "apple",
          "netflix", "instagram", "sbi", "hdfc", "icici", "paytm"]

# Official domains for each brand. A brand name in the host is not a red flag
# when the host is (a subdomain of) one of these domains.
BRAND_DOMAINS = {
    "paypal": ("paypal.com", "paypal.me"),
    "google": ("google.com", "google.co.in", "google.co.uk", "google.de", "google.org"),
    "facebook": ("facebook.com", "fb.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com", "bing.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.fr",
               "amazon.ca", "amazon.com.au", "amazon.co.jp", "amazon.it", "amazon.es",
               "amazon.sg", "amazon.ae"),
    "apple": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "instagram": ("instagram.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbiyono.sbi", "statebankofindia.com"),
    "hdfc": ("hdfcbank.com", "hdfc.com", "hdfclife.com"),
    "icici": ("icicibank.com", "icicibank.co.in", "icici.com"),
    "paytm": ("paytm.com", "paytmbank.com"),
}
TRUSTED_DOMAINS = TRUSTED_DOMAINS + [d for domains in BRAND_DOMAINS.values() for d in domains]

# Minimum benign probability for the "no red flags found" result.
# It is a caution result, not a claim that the site is safe.
NO_RED_FLAGS_MIN_BENIGN = 0.65

SUSPICIOUS_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".zip")
SHORTENERS = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "cutt.ly"]
EMAIL_PATTERN = re.compile(r"^[^@\s/:]+@[^@\s/:]+\.[a-zA-Z]{2,}$")

STRONG_FLAGS = {
    "The URL uses an IP address instead of a domain name",
    "The URL contains an '@' symbol",
    "Punycode (lookalike characters) is used",
    "Suspicious top-level domain (TLD)",
    "URL shortener used (real destination is hidden)",
    "Contains a well-known brand name but the domain is not official",
}

def normalize_url(url):
    u = url.strip().lower()
    u = re.sub(r"^[a-z][a-z0-9+.-]*://", "", u)
    if u.startswith("www."):
        u = u[4:]
    return u.rstrip("/")

def get_host(url):
    u = url.strip()
    if not re.match(r"^[a-zA-Z]+://", u):
        u = "http://" + u
    host = (urlparse(u).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host

def is_trusted(host):
    return (any(host == d or host.endswith("." + d) for d in TRUSTED_DOMAINS)
            or host.endswith(TRUSTED_SUFFIXES))

def red_flags(url, host):
    flags = []
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        flags.append("The URL uses an IP address instead of a domain name")
    if "@" in url:
        flags.append("The URL contains an '@' symbol")
    if "xn--" in host:
        flags.append("Punycode (lookalike characters) is used")
    if host.endswith(SUSPICIOUS_TLDS):
        flags.append("Suspicious top-level domain (TLD)")
    if host in SHORTENERS:
        flags.append("URL shortener used (real destination is hidden)")
    if host.count(".") >= 4:
        flags.append("Too many subdomains (more than 3 dots in the domain)")
    if any(b in host for b in BRANDS) and not is_trusted(host):
        flags.append("Contains a well-known brand name but the domain is not official")
    if host.count("-") >= 3:
        flags.append("Too many hyphens in the domain")
    return flags

def ml_predict(url):
    text = normalize_url(url)
    feats = pd.DataFrame([extract_features(text)])
    X_text = vectorizer.transform([text])
    X_num = csr_matrix(scaler.transform(feats))
    X = hstack([X_text, X_num])
    proba = model.predict_proba(X)[0]
    classes = label_encoder.inverse_transform(model.classes_)
    return dict(zip(classes, proba))

def result_card(bg, border, text):
    st.markdown(f"""
    <div style="background:{bg};padding:25px;border-radius:15px;
    border-left:7px solid {border};text-align:center;
    font-size:24px;color:white;font-weight:bold;">{text}</div>
    """, unsafe_allow_html=True)
    
# Title
st.markdown("""
<div style="text-align:center;padding-top:35px;">
<h1 style="font-size:70px;font-weight:800;color:#ffffff;
            text-shadow:0px 0px 18px rgba(255,255,255,0.35);
            margin-bottom:5px;">
🛡️ PhishGuard-AI
</h1>
<h2 style="color:#38bdf8;margin-top:-10px;">
AI Powered Phishing URL Detection
</h2>
<p style="font-size:20px;color:#e5e7eb;">
Analyze any website URL and instantly identify whether it is
safe or potentially suspicious.
</p>
</div>
""", unsafe_allow_html=True)
st.write("")

# URL Input
col1,col2,col3=st.columns([1,4,1])
with col2:
   url = st.text_input(
    "",
    placeholder="🔗 Paste Website URL here...",
    label_visibility="collapsed"
)

# Predict Button
left, center, right = st.columns([2,1,2])

with center:
    analyze = st.button("🔍 Analyze URL")

if analyze:
    if url.strip() == "":
        st.warning("⚠ Please enter a website URL.")
    elif EMAIL_PATTERN.match(url.strip()):
        st.warning("⚠ This looks like an email address. Please enter a website URL (e.g., example.com).")
    elif "." not in url:
        st.warning("⚠ Please enter a valid website URL (e.g., example.com)")
    else:
        host = get_host(url)
        flags = red_flags(url, host)
        probs = ml_predict(url)
        p_benign = probs.get("benign", 0.0)
        top_class = max(probs, key=probs.get)

        st.write("")
        if is_trusted(host) and not flags:
            result_card("#052e16", "#22c55e", "✅ SAFE WEBSITE")
            st.info("Trusted / official domain.")
        elif flags and (any(f in STRONG_FLAGS for f in flags) or p_benign < 0.30 or len(flags) >= 2):
            result_card("#450a0a", "red", "🚨 PHISHING / MALICIOUS WEBSITE DETECTED")
            if any(f in STRONG_FLAGS for f in flags):
                st.error("The phishing verdict comes from the red flag rules below.")
                st.info(f"ML model prediction: {top_class} ({probs[top_class]*100:.1f}%)")
            else:
                st.error(f"Predicted category: **{top_class}** ({probs[top_class]*100:.1f}%)")
        elif p_benign >= NO_RED_FLAGS_MIN_BENIGN and not flags:
            result_card("#422006", "#f59e0b", "⚠ NO RED FLAGS FOUND - NOT VERIFIED")
            st.info(
                f"No red flags were found. ML model benign probability: {p_benign*100:.1f}%. "
                "The domain is not on the verified list, so this does not prove the site is safe."
            )
        else:
            result_card("#422006", "#f59e0b", "⚠ UNVERIFIED - PROCEED WITH CAUTION")
            if flags:
                st.warning(f"Benign probability: {p_benign*100:.1f}%")
            else:
                st.warning(
                    f"No red flags found, but the domain is not on the verified list. "
                    f"ML benign probability: {p_benign*100:.1f}%"
                )

        if flags:
            st.markdown("**Red flags found:**")
            for f in flags:
                st.markdown(f"- {f}")
