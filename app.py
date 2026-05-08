import streamlit as st
import pandas as pd
import joblib
import time
from datetime import datetime
import socket
import requests

# ===== PAGE CONFIG =====
st.set_page_config(
    page_title="URL Attack Detection",
    page_icon="🔐",
    layout="wide"
)

# ===== CUSTOM CSS =====
st.markdown("""
<style>
body {
    background-color: #0e1117;
}
.stTextInput input {
    border-radius: 10px;
}
.stButton button {
    border-radius: 10px;
    background-color: #00FFD1;
    color: black;
    font-weight: bold;
}
</style>
""", unsafe_allow_html=True)

# ===== HEADER =====
st.markdown("""
<h1 style='text-align: center; color: #00FFD1;'>
🔐 URL Attack Detection System
</h1>
<p style='text-align: center; color: #AAAAAA; font-size:18px;'>
Analyze URLs using ML + Cyber Threat Intelligence
</p>
""", unsafe_allow_html=True)

# ===== SIDEBAR =====
st.sidebar.title("⚙ Settings")

mode = st.sidebar.selectbox(
    "Detection Mode",
    ["Auto", "Rule-Based Only", "ML Only"]
)

# ===== LOAD MODEL =====
try:
    model = joblib.load("model.pkl")
except:
    model = None

# ===== FEATURE EXTRACTION =====
def extract_features(url):
    return [
        len(url),
        url.count('.'),
        url.count('/'),
        url.count('-'),
        url.count('@'),
        url.count('?'),
        url.count('=')
    ]

# ===== RULE-BASED DETECTION =====
def detect_attack_type(url):
    u = url.lower()

    if "union select" in u or "or 1=1" in u:
        return "SQL Injection"
    if "<script>" in u:
        return "Cross-Site Scripting (XSS)"
    if "../" in u:
        return "Directory Traversal"
    if "@" in url and "http" in url:
        return "Phishing / URL Spoofing"
    if "=" in url and "&" in url:
        return "HTTP Parameter Pollution"

    return None

# ===== URL INTELLIGENCE FUNCTION =====
def get_url_info(url):
    try:
        domain = url.split("//")[-1].split("/")[0]
        ip = socket.gethostbyname(domain)

        # FIX: added timeout
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        data = response.json()

        return {
            "domain": domain,
            "ip": ip,
            "country": data.get("country"),
            "city": data.get("city"),
            "isp": data.get("isp")
        }
    except:
        return None

# ===== INPUT =====
st.markdown("### 🔎 Enter URL to Analyze")

url = st.text_input("", placeholder="https://example.com/login?user=admin")
analyze = st.button("🚀 Analyze URL")

# ===== ANALYSIS =====
if analyze and url:

    with st.spinner("Analyzing URL..."):
        time.sleep(1)

        result = ""
        method = ""

        # RULE CHECK
        if mode != "ML Only":
            attack = detect_attack_type(url)
        else:
            attack = None

        if attack:
            result = f"{attack} Detected"
            method = "Rule-Based Detection"

        else:
            if model and mode != "Rule-Based Only":
                features = extract_features(url)
                prediction = model.predict([features])[0]

                if prediction == 1:
                    result = "Malicious URL (Unknown Type)"
                else:
                    result = "Safe URL"

                method = "Machine Learning"
            else:
                result = "Safe URL"
                method = "Default"

    # ===== RESULT DISPLAY =====
    if "Detected" in result:
        st.markdown(f"""
        <div style="padding:20px; border-radius:10px; background-color:#2b0000;">
        ❌ <b style="color:red;">{result}</b>
        </div>
        """, unsafe_allow_html=True)
    else:
        st.markdown(f"""
        <div style="padding:20px; border-radius:10px; background-color:#002b00;">
        ✅ <b style="color:lime;">{result}</b>
        </div>
        """, unsafe_allow_html=True)

    # ===== BASIC INFO =====
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("📊 URL Info")
        st.write(url)

    with col2:
        st.subheader("🧠 Detection Method")
        st.write(method)

    # ===== URL INTELLIGENCE =====
    info = get_url_info(url)

    if info:
        st.markdown("---")
        st.subheader("🌍 URL Intelligence")

        col1, col2 = st.columns(2)

        with col1:
            st.write("🌐 Domain:", info["domain"])
            st.write("📡 IP Address:", info["ip"])

        with col2:
            st.write("🌎 Country:", info["country"])
            st.write("🏙 City:", info["city"])
            st.write("🏢 ISP:", info["isp"])

    # ===== SAVE LOG =====
    log_data = {
        "Time": datetime.now(),
        "URL": url,
        "Result": result,
        "Method": method
    }

    df_log = pd.DataFrame([log_data])

    try:
        df_log.to_csv("logs.csv", mode='a', header=False, index=False)
    except:
        df_log.to_csv("logs.csv", index=False)

# ===== HISTORY =====
st.markdown("---")
st.subheader("📜 Scan History")

try:
    df = pd.read_csv("logs.csv")

    # FIX: removed deprecated warning
    st.dataframe(df, width="stretch")

    st.download_button("⬇ Download CSV", df.to_csv(index=False))
    st.download_button("⬇ Download JSON", df.to_json())

except:
    st.info("No scans yet")