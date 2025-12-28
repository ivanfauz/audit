import streamlit as st
import ssl
import socket
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
from datetime import datetime
import json
import io
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed

# --- CONFIGURATION ---
st.set_page_config(page_title="Q-Scan Pro | Quantum Auditor", layout="wide", page_icon="🛡️")

# --- ENHANCED CSS ---
st.markdown("""
<style>
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap');
  :root{
    --bg:#071017; --card:#0f1720; --accent:#66fcf1; --muted:#9aa3a8; --accent-2:#45a29e;
  }
  .stApp{background: linear-gradient(180deg, var(--bg) 0%, #071622 100%); color: #e6eef0; font-family: Inter, system-ui, sans-serif}
  header[data-testid='stHeader']{display:none}
  .app-header{display:flex;align-items:center;gap:16px}
  .app-logo{background:linear-gradient(90deg,var(--accent),var(--accent-2));width:56px;height:56px;border-radius:12px;display:flex;align-items:center;justify-content:center;font-size:28px;box-shadow:0 6px 20px rgba(0,0,0,0.6)}
  h1, h2, h3{color:var(--accent);margin:0}
  .subtitle{color:var(--muted);margin-top:6px}

  .card{background:linear-gradient(180deg, rgba(255,255,255,0.02), rgba(255,255,255,0.01));border:1px solid rgba(102,252,241,0.06);padding:16px;border-radius:12px}
  .metric{font-size:28px;font-weight:700;color:#ffffff}
  .small{font-size:12px;color:var(--muted)}

  .stButton>button{background:linear-gradient(90deg,var(--accent-2),var(--accent));color:#071017;font-weight:700;border-radius:10px;padding:10px 18px}
  .stDownloadButton>button{background:transparent;border:1px solid rgba(255,255,255,0.06);color:var(--accent)}

  .risk-critical{color:#ff6b6b;font-weight:700}
  .risk-high{color:#ff9f43;font-weight:700}
  .risk-medium{color:#ffd166;font-weight:700}
  .risk-low{color:var(--accent);font-weight:700}

  /* Dataframe / table tweaks */
  .stDataFrame table{background:transparent;border-collapse:collapse}
  .stDataFrame thead th{background:transparent;color:var(--accent);}

  /* Sidebar polish */
  .css-1d391kg .stSidebar{background:linear-gradient(180deg,#061018,#081520);border-right:1px solid rgba(102,252,241,0.04)}

  @media (max-width: 600px){.app-logo{width:46px;height:46px}}
</style>
""", unsafe_allow_html=True)


def render_sidebar():
    with st.sidebar:
        st.markdown("""
        <div style='display:flex;align-items:center;gap:12px'>
          <div style='font-size:28px;background:linear-gradient(90deg,#66fcf1,#45a29e);width:44px;height:44px;border-radius:10px;display:flex;align-items:center;justify-content:center'>🛡️</div>
          <div>
            <div style='font-weight:700;color:#e6eef0'>Q-Scan Pro</div>
            <div style='font-size:12px;color:#9aa3a8'>Quantum readiness scanner</div>
          </div>
        </div>
        """, unsafe_allow_html=True)

        st.markdown("---")
        st.markdown("**Quick Controls**")
        st.slider("Concurrency (threads)", 1, 20, 5, key='concurrency')
        st.checkbox("Show advanced logs", value=False, key='show_logs')
        st.markdown("---")
        st.markdown("**Tips**\n- Gunakan CSV dengan kolom `hostname`.\n- Untuk hasil terbaik, jalankan scan dari server dengan akses 443.")


# --- NIST PQC REFERENCE STANDARDS ---
NIST_STANDARDS = {
    "approved_algorithms": ["CRYSTALS-Kyber", "CRYSTALS-Dilithium", "SPHINCS+"],
    "safe_protocols": ["TLSv1.3"],
    "safe_ciphers": ["AES256-GCM", "CHACHA20-POLY1305"],
    "vulnerable_key_exchange": ["RSA", "DH", "ECDH-secp256r1"]
}

# --- ENHANCED SCANNING ENGINE ---
def analyze_target_advanced(hostname):
    """
    Advanced Quantum Readiness Assessment
    Based on NIST Post-Quantum Cryptography Standards
    """
    data = {
        "hostname": hostname,
        "score": 0,
        "protocol_ver": "Unknown",
        "cipher_algo": "Unknown",
        "key_exchange": "Unknown",
        "key_size": 0,
        "pqc_ready": False,
        "m_protocol": 0,
        "m_key_strength": 0,
        "m_cipher": 0,
        "m_cert": 0,
        "m_pqc": 0,
        "status": "Error",
        "recommendations": [],
        "vulnerabilities": [],
        "scan_time": datetime.now().isoformat()
    }

    try:
        context = ssl.create_default_context()
        conn = context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=hostname)
        conn.settimeout(5.0)
        conn.connect((hostname, 443))
        cert = conn.getpeercert()
        cipher = conn.cipher()
        conn.close()

        # Parse Data
        data["protocol_ver"] = cipher[1]
        data["cipher_algo"] = cipher[0]
        data["key_size"] = cipher[2]
        
        # SCORING LOGIC (NIST-based)
        
        # 1. Protocol Security (30%)
        if data["protocol_ver"] == "TLSv1.3":
            data["m_protocol"] = 100
        elif data["protocol_ver"] == "TLSv1.2":
            data["m_protocol"] = 50
            data["vulnerabilities"].append("TLS 1.2 vulnerable to downgrade attacks")
            data["recommendations"].append("Upgrade to TLS 1.3 immediately")
        else:
            data["m_protocol"] = 10
            data["vulnerabilities"].append(f"{data['protocol_ver']} is deprecated")
        
        # 2. Cipher Strength (25%)
        if "AES256" in data["cipher_algo"] or "CHACHA20" in data["cipher_algo"]:
            data["m_cipher"] = 90
        elif "AES128" in data["cipher_algo"]:
            data["m_cipher"] = 60
            data["recommendations"].append("Consider upgrading to AES-256-GCM")
        else:
            data["m_cipher"] = 20
            data["vulnerabilities"].append("Weak cipher suite detected")
        
        # 3. Key Exchange Analysis (25%)
        key_ex = data["cipher_algo"].split("-")[0]
        data["key_exchange"] = key_ex
        
        if "RSA" in key_ex:
            data["m_key_strength"] = 20
            data["vulnerabilities"].append("RSA vulnerable to Shor's Algorithm")
            data["recommendations"].append("Implement hybrid key exchange (X25519 + Kyber)")
        elif "ECDHE" in key_ex or "ECDH" in key_ex:
            data["m_key_strength"] = 50
            data["recommendations"].append("Prepare for PQC migration (2030 deadline)")
        else:
            data["m_key_strength"] = 30
        
        # 4. Certificate Validity (10%)
        if cert:
            data["m_cert"] = 70
        else:
            data["m_cert"] = 0
        
        # 5. PQC Readiness (10%)
        # Check if any PQC algorithm is mentioned (future-proofing)
        pqc_keywords = ["kyber", "dilithium", "sphincs"]
        if any(kw in data["cipher_algo"].lower() for kw in pqc_keywords):
            data["m_pqc"] = 100
            data["pqc_ready"] = True
        else:
            data["m_pqc"] = 0
            data["recommendations"].append("No PQC algorithms detected - plan migration")
        
        # Final Score Calculation
        weights = {"protocol": 0.30, "cipher": 0.25, "key": 0.25, "cert": 0.10, "pqc": 0.10}
        data["score"] = int(
            data["m_protocol"] * weights["protocol"] +
            data["m_cipher"] * weights["cipher"] +
            data["m_key_strength"] * weights["key"] +
            data["m_cert"] * weights["cert"] +
            data["m_pqc"] * weights["pqc"]
        )
        
        # Risk Classification
        if data["score"] >= 80:
            data["status"] = "Quantum Safe"
        elif data["score"] >= 60:
            data["status"] = "Moderate Risk"
        elif data["score"] >= 40:
            data["status"] = "High Risk"
        else:
            data["status"] = "Critical Vulnerability"

    except socket.timeout:
        data["status"] = "Timeout"
        data["vulnerabilities"].append("Connection timeout - possible firewall")
    except socket.gaierror:
        data["status"] = "DNS Error"
        data["vulnerabilities"].append("Domain not found")
    except Exception as e:
        data["status"] = "Unreachable"
        data["vulnerabilities"].append(f"Error: {str(e)[:50]}")
    
    return data

# --- BATCH SCANNING ---
def batch_scan_targets(hostnames, max_workers=5):
    """Scan multiple targets concurrently"""
    results = []
    progress_bar = st.progress(0)
    status_text = st.empty()
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(analyze_target_advanced, host): host for host in hostnames}
        
        for i, future in enumerate(as_completed(futures)):
            hostname = futures[future]
            try:
                result = future.result()
                results.append(result)
            except Exception as e:
                results.append({
                    "hostname": hostname,
                    "status": "Error",
                    "score": 0,
                    "vulnerabilities": [str(e)]
                })
            
            progress = (i + 1) / len(hostnames)
            progress_bar.progress(progress)
            status_text.text(f"Scanning {i+1}/{len(hostnames)}: {hostname}")
    
    progress_bar.empty()
    status_text.empty()
    return results

# --- UI COMPONENTS ---
def render_header():
    col1, col2 = st.columns([3, 1])
    with col1:
        st.title("🛡️ Q-Scan Pro Enhanced")
        st.markdown("*Advanced Quantum Readiness Assessment Platform*")
    with col2:
        st.caption("NIST PQC Compliant")
        st.caption(f"Build: {datetime.now().strftime('%Y-%m-%d')}")

def render_comparison_radar(data_a, data_b, name_a, name_b):
    categories = ['Protocol', 'Cipher', 'Key Exchange', 'Certificate', 'PQC Ready']
    
    fig = go.Figure()

    fig.add_trace(go.Scatterpolar(
        r=[data_a['m_protocol'], data_a['m_cipher'], data_a['m_key_strength'], 
           data_a['m_cert'], data_a['m_pqc']],
        theta=categories,
        fill='toself',
        name=name_a,
        line_color='#66fcf1'
    ))
    
    fig.add_trace(go.Scatterpolar(
        r=[data_b['m_protocol'], data_b['m_cipher'], data_b['m_key_strength'], 
           data_b['m_cert'], data_b['m_pqc']],
        theta=categories,
        fill='toself',
        name=name_b,
        line_color='#ff007f'
    ))

    fig.update_layout(
        polar=dict(
            radialaxis=dict(visible=True, range=[0, 100], gridcolor='#45a29e'),
            bgcolor='#1f2833'
        ),
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font=dict(color='white'),
        showlegend=True,
        margin=dict(l=40, r=40, t=40, b=40)
    )
    return fig

def render_batch_results(results_df):
    """Render batch scan results with advanced analytics"""
    
    # Summary Statistics
    st.markdown("### 📊 Scan Summary")
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("Total Scanned", len(results_df))
    with col2:
        safe_count = len(results_df[results_df['score'] >= 80])
        st.metric("Quantum Safe", safe_count, f"{safe_count/len(results_df)*100:.1f}%")
    with col3:
        avg_score = results_df['score'].mean()
        st.metric("Average Score", f"{avg_score:.1f}", "")
    with col4:
        critical = len(results_df[results_df['score'] < 40])
        st.metric("Critical Risk", critical, delta_color="inverse")
    
    # Distribution Chart
    st.markdown("### 📈 Score Distribution")
    fig = px.histogram(results_df, x='score', nbins=20, 
                       color_discrete_sequence=['#66fcf1'],
                       labels={'score': 'Quantum Readiness Score'})
    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(31,40,51,0.7)',
        font=dict(color='white')
    )
    st.plotly_chart(fig, use_container_width=True)
    
    # Top Vulnerabilities
    st.markdown("### 🔴 Top 10 Most Vulnerable")
    worst_10 = results_df.nsmallest(10, 'score')[['hostname', 'score', 'status', 'protocol_ver']]
    st.dataframe(worst_10, use_container_width=True)
    
    # Export Options
    st.markdown("### 💾 Export Results")
    col_exp1, col_exp2 = st.columns(2)
    
    with col_exp1:
        csv = results_df.to_csv(index=False)
        st.download_button("📥 Download CSV", csv, "qscan_results.csv", "text/csv")
    
    with col_exp2:
        json_data = results_df.to_json(orient='records', indent=2)
        st.download_button("📥 Download JSON", json_data, "qscan_results.json", "application/json")

# --- MAIN APP ---
render_header()

# Mode Selection
st.markdown("---")
mode = st.radio("Select Scan Mode", ["🎯 Compare 2 Targets", "📋 Batch Scan (CSV Upload)", "🏛️ Quick Scan: Indonesia Universities"], horizontal=True)

if mode == "🎯 Compare 2 Targets":
    st.markdown("### 🎯 Target Comparison Mode")
    c1, c2 = st.columns(2)
    
    with c1:
        target_a = st.text_input("Target A", "ugm.ac.id")
    with c2:
        target_b = st.text_input("Target B", "ui.ac.id")
    
    if st.button("🚀 Analyze & Compare", use_container_width=True):
        with st.spinner("Quantum Handshake in Progress..."):
            res_a = analyze_target_advanced(target_a)
            res_b = analyze_target_advanced(target_b)
            
            st.markdown("---")
            
            col_res_a, col_viz, col_res_b = st.columns([1, 1.5, 1])
            
            with col_res_a:
                st.markdown(f"### {target_a}")
                st.markdown(f"<h1 style='text-align:center; font-size: 60px;'>{res_a['score']}</h1>", unsafe_allow_html=True)
                st.markdown(f"<p style='text-align:center;' class='risk-{res_a['status'].lower().replace(' ', '-')}'>{res_a['status']}</p>", unsafe_allow_html=True)
                st.info(f"🔐 {res_a['protocol_ver']} | {res_a['cipher_algo'][:25]}")
                
                if res_a['vulnerabilities']:
                    with st.expander("⚠️ Vulnerabilities"):
                        for vuln in res_a['vulnerabilities']:
                            st.warning(vuln)
            
            with col_viz:
                st.markdown("#### Quantum Resilience Map")
                fig = render_comparison_radar(res_a, res_b, target_a, target_b)
                st.plotly_chart(fig, use_container_width=True)
                
                winner = target_a if res_a['score'] >= res_b['score'] else target_b
                st.success(f"🏆 **{winner}** is more Quantum-Ready")
            
            with col_res_b:
                st.markdown(f"### {target_b}")
                st.markdown(f"<h1 style='text-align:center; font-size: 60px; color:#ff007f'>{res_b['score']}</h1>", unsafe_allow_html=True)
                st.markdown(f"<p style='text-align:center;' class='risk-{res_b['status'].lower().replace(' ', '-')}'>{res_b['status']}</p>", unsafe_allow_html=True)
                st.warning(f"🔐 {res_b['protocol_ver']} | {res_b['cipher_algo'][:25]}")
                
                if res_b['vulnerabilities']:
                    with st.expander("⚠️ Vulnerabilities"):
                        for vuln in res_b['vulnerabilities']:
                            st.error(vuln)

elif mode == "📋 Batch Scan (CSV Upload)":
    st.markdown("### 📋 Batch Scan Mode")
    st.info("Upload CSV dengan kolom 'hostname' (contoh: ugm.ac.id, ui.ac.id, itb.ac.id)")
    
    uploaded_file = st.file_uploader("Upload CSV File", type=['csv'])
    
    if uploaded_file:
        df = pd.read_csv(uploaded_file)
        if 'hostname' in df.columns:
            st.success(f"✅ Loaded {len(df)} targets")
            
            if st.button("🚀 Start Batch Scan", use_container_width=True):
                hostnames = df['hostname'].tolist()
                results = batch_scan_targets(hostnames)
                results_df = pd.DataFrame(results)
                
                st.session_state['batch_results'] = results_df
                render_batch_results(results_df)
        else:
            st.error("❌ CSV must contain 'hostname' column")
    
    if 'batch_results' in st.session_state:
        st.markdown("---")
        st.markdown("### 📊 Previous Scan Results")
        render_batch_results(st.session_state['batch_results'])

else:  # Quick Scan Universities
    st.markdown("### 🏛️ Quick Scan: Top Indonesian Universities")
    
    default_targets = [
        "ugm.ac.id", "ui.ac.id", "itb.ac.id", "unair.ac.id", "ipb.ac.id",
        "undip.ac.id", "its.ac.id", "unpad.ac.id", "ub.ac.id", "uns.ac.id"
    ]
    
    if st.button("🚀 Scan Top 10 Universities", use_container_width=True):
        results = batch_scan_targets(default_targets)
        results_df = pd.DataFrame(results)
        
        st.session_state['univ_results'] = results_df
        render_batch_results(results_df)
    
    if 'univ_results' in st.session_state:
        st.markdown("---")
        render_batch_results(st.session_state['univ_results'])

# --- FOOTER ---
st.markdown("---")
st.caption("Q-Scan Pro © 2025 | Powered by Python SSL + NIST PQC Standards | Made for Indonesia Emas 2045")


