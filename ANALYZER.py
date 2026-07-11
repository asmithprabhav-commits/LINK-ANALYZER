import streamlit as st
import re
from urllib.parse import urlparse
# To humlog ko common pattern notice karne ke liye function bnana hoga 

def scan_url(link):
    total_risk = 0
    red_flags = []
    # ab raw ip check karwana hoga kyunki phishing sites kabhi kabhi domain name ki jagah ip address use karte h
    if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', link):
        total_risk += 30
        red_flags.append("Contains an IP address instead of a domain name.")
    # ab @ bhi check karwana h kyunki phishing sites kabhi kabhi @ symbol use karte h jisse wo apne true destination ko mask kar sake
    if "@" in link:
        total_risk += 20
        red_flags.append("Contains '@' symbol (often used to mask the true destination).")

    #phishing sites m most common pattern h ki wo domain name m hyphen use karte h jisse wo apne true domain ko mask kar sake
    parsed = urlparse(link)
    if parsed.netloc and "-" in parsed.netloc:
        total_risk += 10
        red_flags.append("Domain contains hyphens (common in phishing).")

    # 4. lambe url ko check krna 
    if len(link) > 75:
        total_risk += 10
        red_flags.append("URL is unusually long.")

    # basic http check kyunki encryption nhi hoga to phishing sites m mostly http use karte h
    if not link.startswith("https"):
        total_risk += 20
        red_flags.append("Does not use secure HTTPS encryption.")

    return total_risk, red_flags


#AB ISKO WEB P DEPLOY KRNE KE LIYE STREAMLIT KA USE KARNA HAI

st.set_page_config(page_title="URL Security Scanner", page_icon="🛡️")

st.title("🛡️ Phishing URL Analyzer")
st.write("Paste a suspicious link below to scan it for common phishing indicators.")

#USER SE URL LO
url_input = st.text_input("Enter URL here:", placeholder="http://example.com")

if st.button("Scan URL"):
    # DKHO KI KUCH TYPE KI URL HAI YA NHI
    if url_input:
        st.write("### Analysis Results:")
        
        #UPER SE SCANNING FUNCTION KO CALL KARO
        score, warnings = scan_url(url_input)
        
        #FINAL CONCLUSION DIKHA DO
        if score == 0:
            st.success("✅ **Risk Score: 0/100** - URL looks clean based on basic metrics.")
        elif score < 40:
            st.warning(f"⚠️ **Risk Score: {score}/100** - Proceed with caution.")
        else:
            st.error(f"🚨 **Risk Score: {score}/100** - HIGH RISK. Do not click this link.")
        
        # Print karwana hoga ki kya warning to trigger kr rha
        if warnings:
            st.write("**Detected Threat Indicators:**")
            for w in warnings:
                st.write(f"- {w}")
    else:
        st.error("Please enter a valid URL first.")