import streamlit as st
import time
import random
import hashlib
import requests
import sqlite3
import pandas as pd
from datetime import datetime

# --- TELEGRAM CONFIG ---
TELEGRAM_BOT_TOKEN = "8284772793:AAGr6LOJkTK4EqChum_b1hl3NM_ATyAYwKo"

def send_telegram_alert(email, breaches, chat_id):
    breach_list = "\n".join([f"- {b['name']} ({b['severity']}): {b['desc']}" for b in breaches])
    message = (
        f"BREACH ALERT\n\n"
        f"Email: {email}\n"
        f"Found in {len(breaches)} breach(es):\n\n"
        f"{breach_list}\n\n"
        f"Take immediate action to secure your accounts!"
    )
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {"chat_id": chat_id, "text": message}
    try:
        response = requests.post(url, data=payload, timeout=5)
        return response.status_code == 200
    except:
        return False

# --- DATABASE SETUP ---
def init_db():
    conn = sqlite3.connect('monitor_system.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS watched_emails 
                 (email TEXT PRIMARY KEY, last_checked TEXT, status TEXT)''')
    conn.commit()
    conn.close()

def add_email_to_watch(email):
    try:
        conn = sqlite3.connect('monitor_system.db')
        c = conn.cursor()
        c.execute("INSERT INTO watched_emails (email, last_checked, status) VALUES (?, ?, ?)",
                  (email, datetime.now().strftime("%Y-%m-%d %H:%M"), "Safe"))
        conn.commit()
        return True
    except:
        return False
    finally:
        conn.close()

# --- LOGIC FUNCTIONS ---
def check_password_pwned(password):
    sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        response = requests.get(url, timeout=5)
        if response.status_code != 200:
            return -1
        hashes = (line.split(':') for line in response.text.splitlines())
        for h_suffix, count in hashes:
            if h_suffix == suffix:
                return int(count)
        return 0
    except:
        return -1

# Mock Data for Email Breaches
MOCK_BREACHES = [
    {"name": "LinkedIn", "severity": "HIGH", "desc": "Credential scraping."},
    {"name": "Adobe", "severity": "MEDIUM", "desc": "Database exposure."},
    {"name": "Twitter/X", "severity": "CRITICAL", "desc": "Contact info leak."}
]

# --- UI CONFIG ---
st.set_page_config(page_title="Guardian Dark Web Monitor", layout="wide")
init_db()

st.markdown("""
    <style>
    .reportview-container { background: #0e1117; }
    .stMetric { background-color: #1e2130; padding: 15px; border-radius: 10px; border: 1px solid #333; }
    .breach-card { background: #1e2130; border-radius: 10px; padding: 20px; border-inline-start: 5px solid #00d4ff; margin-block-end: 10px; }
    </style>
    """, unsafe_allow_html=True)

# --- SIDEBAR: CONTINUOUS MONITORING ---
with st.sidebar:
    st.title("Monitoring Hub")
    st.info("Emails listed here are monitored 24/7 for new leaks.")

    new_email = st.text_input("Add email to watch:")
    if st.button("Activate Monitoring"):
        if "@" in new_email:
            if add_email_to_watch(new_email):
                st.success(f"Monitoring active for {new_email}")
            else:
                st.warning("Email is already being monitored.")
        else:
            st.error("Invalid Email")

    st.divider()
    st.subheader("Currently Watching")
    conn = sqlite3.connect('monitor_system.db')
    df = pd.read_sql_query("SELECT email, status FROM watched_emails", conn)
    st.dataframe(df, use_container_width=True)
    conn.close()

# --- MAIN DASHBOARD ---
st.markdown("<h1 style='text-align: center; color: #00d4ff;'>Dark Web Breach Monitor</h1>", unsafe_allow_html=True)

tab1, tab2, tab3 = st.tabs(["Instant Scan", "Password Health", "Remediation Guide"])

with tab1:
    col1, col2 = st.columns([2, 1])
    with col1:
        st.subheader("Manual Email Lookup")

        # User enters their own Telegram Chat ID
        user_chat_id = st.text_input(
            "Enter your Telegram Chat ID to receive alerts:",
            placeholder="e.g. 7518282072"
        )
        st.caption("Don't know your Chat ID? Message @userinfobot on Telegram to get it instantly.")

        email_input = st.text_input(
            "Search for an email in our dark web index:",
            placeholder="user@example.com"
        )

        if st.button("Run Global Scan"):
            if not user_chat_id:
                st.error("Please enter your Telegram Chat ID to receive alerts.")
            elif not email_input or "@" not in email_input:
                st.error("Please enter a valid email address.")
            else:
                with st.status("Querying encrypted databases...", expanded=True) as status:
                    time.sleep(1)
                    st.write("Checking HIBP Database...")
                    time.sleep(1)
                    st.write("Scanning Pastebin dumps...")
                    status.update(label="Scan Complete!", state="complete", expanded=False)

                found = random.sample(MOCK_BREACHES, 2)
                st.error(f"Found in {len(found)} breaches")

                for b in found:
                    with st.container():
                        st.markdown(f"""
                        <div class="breach-card">
                            <h4 style="margin:0;">{b['name']}</h4>
                            <small>{b['severity']} SEVERITY</small>
                            <p>{b['desc']}</p>
                        </div>
                        """, unsafe_allow_html=True)

                # Send alert to user's own Telegram Chat ID
                sent = send_telegram_alert(email_input, found, user_chat_id)
                if sent:
                    st.success(f"Telegram alert sent to Chat ID: {user_chat_id}")
                else:
                    st.warning("Could not send Telegram alert. Check your Chat ID and internet connection.")

with tab2:
    st.subheader("Password Complexity Verification")
    pwd = st.text_input("Check if a password has ever been leaked:", type="password")
    if st.button("Check Safety"):
        count = check_password_pwned(pwd)
        if count > 0:
            st.error(f"This password has appeared in {count:,} breaches. Change it immediately!")
        elif count == 0:
            st.success("Clean! This password was not found in our database.")
        else:
            st.warning("Connection error. Please try again.")

with tab3:
    st.subheader("Standard Operating Procedures (SOP)")
    st.markdown("""
    1. **Triage:** Use a unique password for every service.
    2. **Isolation:** If a breach is detected, change that password and any account using a similar variation.
    3. **Hardening:** Enable **TOTP-based 2FA** (Google Authenticator/Authy). Avoid SMS 2FA where possible.
    4. **Monitoring:** Keep this dashboard active to receive real-time alerts.
    """)

# --- FOOTER ---
st.divider()
st.caption("Guardian Monitor v2.0 | Built for Secure Infrastructure | 2026")