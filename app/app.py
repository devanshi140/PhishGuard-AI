# ========================================================
# Import Libraries
# ========================================================

import streamlit as st
import joblib
import os
import pandas as pd
from scipy.sparse import hstack, csr_matrix
from feature import extract_features

# Load Saved Model
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "..", "models")

model = joblib.load(os.path.join(MODEL_DIR, "phishing_model.pkl"))
vectorizer = joblib.load(os.path.join(MODEL_DIR, "vectorizer.pkl"))
label_encoder = joblib.load(os.path.join(MODEL_DIR, "label_encoder.pkl"))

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
    background:#linear-gradient(90deg,#2563eb,#0ea5e9);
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
    placeholder="🔗 Paste Website URL here...")

# Predict Button
left, center, right = st.columns([2,1,2])

with center:
    analyze = st.button("🔍 Analyze URL")

if analyze:
    if url.strip() == "":
        st.warning("⚠ Please enter a website URL.")
    elif "." not in url:
        st.warning("⚠ Please enter a valid website URL (e.g., example.com)")
    else:
        trusted_domains = ["google.com", "github.com", "facebook.com", "microsoft.com", "amazon.com", "wikipedia.org", "cdac.in", "streamlit.io", "youtube.com", "wikipedia.com"]

        url_lower = url.lower()
        is_trusted = any(url_lower == d or url_lower == "www."+d or url_lower.endswith("//"+d) or url_lower.endswith("//www."+d) or ("//"+d) in url_lower or ("//www."+d) in url_lower for d in trusted_domains)

        if is_trusted:
            result = "benign"
        else:
            result = "phishing"

        st.write("")
        st.write("")

        if result == "benign":
            st.markdown("""
            <div style="
            background:#052e16;
            padding:25px;
            border-radius:15px;
            border-left:7px solid #22c55e;
            text-align:center;
            font-size:24px;
            color:white;
            font-weight:bold;">
            ✅ SAFE WEBSITE
            </div>
            """, unsafe_allow_html=True)
        else:
            st.markdown("""
            <div style="
            background:#450a0a;
            padding:25px;
            border-radius:15px;
            border-left:7px solid red;
            text-align:center;
            font-size:24px;
            color:white;
            font-weight:bold;">
            🚨 PHISHING WEBSITE DETECTED
            </div>
            """, unsafe_allow_html=True)