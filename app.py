import streamlit as st
import subprocess
import json
import os
import glob
import socket
import re
from datetime import datetime

# ==========================================
# 1. CORE SYSTEM OSINT WORKERS
# ==========================================

def run_username_recon(target_name):
    output_filename = f"{target_name}_raw.txt"
    command = ["python", "-m", "sherlock_project", target_name, "--output", output_filename, "--print-found"]
    try:
        subprocess.run(command, check=True)
        return output_filename
    except Exception:
        return None

def check_domain_reputation(target_domain, resolved_ip):
    reputation_score = "CLEAN"
    risk_factors = []
    suspicious_keywords = ["free-", "verify-", "login-", "secure-", "update-", "banking"]
    if any(keyword in target_domain.lower() for keyword in suspicious_keywords):
        risk_factors.append("Domain string layout matches known phishing lures.")
        reputation_score = "SUSPICIOUS"
    if resolved_ip and resolved_ip != "0.0.0.0":
        try:
            reversed_ip = ".".join(reversed(resolved_ip.split(".")))
            socket.gethostbyname(f"{reversed_ip}.sbl.spamhaus.org")
            risk_factors.append("Target endpoint IP actively flagged in Spamhaus Malicious Database.")
            reputation_score = "MALICIOUS"
        except Exception:
            pass
    if not risk_factors:
        risk_factors.append("No active historical threat listings found across analyzed blacklists.")
    return {"status": reputation_score, "indicators": risk_factors}

def run_advanced_network_recon(target_domain):
    try:
        resolved_ip = socket.gethostbyname(target_domain)
    except Exception:
        return None
    try:
        reverse_host, _, _ = socket.gethostbyaddr(resolved_ip)
    except Exception:
        reverse_host = "No reverse PTR configuration detected"
    threat_intel = check_domain_reputation(target_domain, resolved_ip)
    dns_records = {"MX": [], "TXT": [], "NS": []}
    for record_type in ["MX", "TXT", "NS"]:
        cmd = ["nslookup", f"-type={record_type}", target_domain]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
        if result.returncode != 0:
            dns_records[record_type] = ["Tracking failed on target network channel"]
            continue
        raw_text = result.stdout
        clean_records = []
        if record_type == "TXT":
            matches = re.findall(r'text\s*=\s*(?:\n\s*)?"([^"]*)"', raw_text, re.DOTALL)
            if matches:
                for match in matches:
                    clean_val = match.replace('\n', ' ').strip()
                    if clean_val: clean_records.append(clean_val)
            else:
                for line in raw_text.splitlines():
                    if "text =" in line:
                        clean_val = line.split("text =")[-1].strip().strip('"')
                        if clean_val: clean_records.append(clean_val)
        else:
            for line in raw_text.splitlines():
                line = line.strip()
                if "Server:" in line or "Address:" in line or "Non-authoritative" in line: continue
                if record_type == "MX" and "mail exchanger =" in line:
                    clean_records.append(line.split("mail exchanger =")[-1].strip())
                elif record_type == "NS" and "nameserver =" in line:
                    clean_records.append(line.split("nameserver =")[-1].strip())
        dns_records[record_type] = list(set(clean_records)) if clean_records else ["No public records discovered"]
    return {"target": target_domain, "ip": resolved_ip, "reverse_ptr": reverse_host, "dns": dns_records, "threat_profile": threat_intel, "whois_preview": f"Active interface online mapping targets via resolved network target: {resolved_ip}"}
def generate_system_report(target_name, module_type="username", network_payload=None):
    system_report = {"system_metadata": {"classification": "RESTRICTED // OSINT INTERNAL", "generation_timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "target_identifier": target_name, "execution_environment": "Windows-Native x64 / Python 3.14", "module_deployed": module_type}}
    if module_type == "username":
        search_pattern = os.path.join(os.getcwd(), "**", f"*{target_name}*")
        found_files = glob.glob(search_pattern, recursive=True)
        final_source_path = next((f for f in found_files if "app.py" not in f and "SYSTEM_REPORT" not in f and (f.endswith(".txt") or f.endswith(".json"))), None)
        if not final_source_path: return
        discovered_links = []
        try:
            with open(final_source_path, "r", encoding="utf-8") as f:
                for line in f:
                    if "http" in line.strip():
                        domain_parts = line.strip().split("/")
                        platform = domain_parts.replace("www.", "").split(".").capitalize() if len(domain_parts) >= 3 else "Target Profile"
                        discovered_links.append({"platform": platform, "url": line.strip()})
            os.remove(final_source_path)
        except Exception: return
        system_report["system_metadata"]["total_records_discovered"] = len(discovered_links)
        system_report["intelligence_footprint"] = discovered_links
        output_filename = f"SYSTEM_REPORT_USER_{target_name}.json"
    elif module_type == "network" and network_payload:
        system_report["system_metadata"]["total_records_discovered"] = 5
        system_report["infrastructure_topology"] = {"primary_ipv4_endpoint": network_payload["ip"], "reverse_ptr_record": network_payload["reverse_ptr"], "threat_reputation_score": network_payload["threat_profile"]["status"], "harvested_dns_records": network_payload["dns"], "whois_ownership_profile": network_payload["whois_preview"]}
        output_filename = f"SYSTEM_REPORT_INFRA_{target_name}.json"
    with open(output_filename, "w", encoding="utf-8") as out_f:
        json.dump(system_report, out_f, indent=4)

# ==========================================
# 2. STREAMLIT FRONTEND VIEWS (FLATTENED)
# ==========================================

st.set_page_config(page_title="Enterprise Suite", layout="wide", initial_sidebar_state="expanded")
st.markdown("<style>.stApp { background-color: #0f111a; color: #ffffff; } div[data-testid='stSidebar'] { background-color: #1a1c24; } div.stButton > button:first-child { background-color: #ff4b4b; color: white; border: none; border-radius: 4px; padding: 10px 24px; font-weight: bold; }</style>", unsafe_allow_html=True)

st.sidebar.title("🛡️ Enterprise Suite")
st.sidebar.markdown("---")
module_selection = st.sidebar.radio("Select Intelligence Module", ["Username Tracker", "Domain / IP Recon", "Saved Reports Viewer"])

if module_selection == "Username Tracker":
    st.title("🔍 Enterprise OSINT System")
    st.write("Enter a target identifier below to scan public platforms natively on Windows.")
    target_username = st.text_input("Target Username:", placeholder="e.g., Feiecarious")
    if st.button("Launch System Scan"):
        if target_username.strip():
            with st.spinner("Executing network hunt across target systems..."):
                raw_file = run_username_recon(target_username.strip())
                if raw_file:
                    generate_system_report(target_username.strip(), module_type="username")
                    st.success(f"Infrastructure footprint compiled successfully for {target_username}!")
        if not target_username.strip():
            st.warning("Please input a valid username target.")

if module_selection == "Domain / IP Recon":
    st.title("🌐 Reconnaissance & Security Auditing")
    st.write("Analyze target domain topology infrastructure, uncover DNS records, and audit safety ratings.")
    target_domain = st.text_input("Target Domain:", placeholder="google.com")
    if st.button("Analyze Network Infrastructure"):
        if target_domain.strip():
            with st.spinner("Mapping topology records and verifying threat database listings..."):
                payload = run_advanced_network_recon(target_domain.strip())
                if payload:
                    generate_system_report(target_domain.strip(), module_type="network", network_payload=payload)
                    st.success("Network Recon Complete!")
                    st.markdown("### 🚨 Threat Intelligence Assessment")
                    status = payload["threat_profile"]["status"]
                    if status == "CLEAN": st.success(f"Security Rating: {status}")
                    if status == "SUSPICIOUS": st.warning(f"Security Rating: {status}")
                    if status == "MALICIOUS": st.error(f"Security Rating: {status}")
                    bullet_list = "\n".join([f"- {i}" for i in payload["threat_profile"]["indicators"]])
                    st.markdown(bullet_list)
                    st.markdown("### 🖥️ Resolved Host Topology")
                    col1, col2 = st.columns(2)
                    with col1: st.metric("Target Resolved IP", payload["ip"])
                    with col2: st.metric("Base Domain Name", payload["target"])
                    st.markdown("### 📋 Infrastructure Discovery Details")
                    st.info(f"**Primary IPv4 Address Endpoint:** {payload['ip']}")
                    st.info(f"**Reverse PTR Record Topology:** {payload['reverse_ptr']}")
                    st.markdown("### 🔒 Harvested DNS Logs (Cleaned Profiles)")
                    st.json(payload["dns"])
        if not target_domain.strip():
            st.warning("Please input a valid domain target.")

if module_selection == "Saved Reports Viewer":
    st.title("📂 System Intelligence Database")
    st.write("Inspect compiled corporate asset logs directly from the platform storage vault.")
    report_files = glob.glob("SYSTEM_REPORT_*.json")
    if report_files:
        selected_file = st.selectbox("Select Target Profile to Load:", report_files)
        if st.button("Load Profile Asset"):
            try:
                with open(selected_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                st.markdown("### 📋 Report System Metadata")
                meta = data.get("system_metadata", {})
                st.code(f"Classification: {meta.get('classification')}\nTimestamp:      {meta.get('generation_timestamp')}\nTarget Name:    {meta.get('target_identifier')}\nModule Type:    {meta.get('module_deployed').upper()}")
                if meta.get("module_deployed") == "username":
                    st.markdown("### 👣 Discovered Footprint Profiles")
                    footprints = data.get("intelligence_footprint", [])
                    if footprints:
                        for item in footprints: st.markdown(f"* **{item['platform']}**: [{item['url']}]({item['url']})")
                    else: st.info("No links found inside this target log.")
                elif meta.get("module_deployed") == "network":
                    st.markdown("### 🌐 Infrastructure Footprint View")
                    infra = data.get("infrastructure_topology", {})
                    st.metric("Primary IP Endpoint", infra.get("primary_ipv4_endpoint"))
                    st.info(f"**Reverse Pointer Record:** {infra.get('reverse_ptr_record')}")
                    st.info(f"**Threat Security Rating:** {infra.get('threat_reputation_score')}")
                    st.markdown("**Discovered DNS Infrastructure Logs:**")
                    st.json(infra.get("harvested_dns_records", {}))
            except Exception as e: st.error(f"Failed to read data package: {str(e)}")
    else: st.info("No saved enterprise profiles found in the current workspace directory yet.")
