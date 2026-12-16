import streamlit as st
import httpx
from datetime import datetime
import os

# ---------------- CONFIGURATION ----------------

st.set_page_config(
    page_title="DevSecOps Vulnerability Scanner",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

API_URL = os.getenv("API_URL", "http://127.0.0.1:8001").rstrip("/")

# ---------------- CUSTOM CSS STYLING ----------------

st.markdown("""
<style>
    /* Global Typography & Spacing */
    .main {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    
    /* Severity Badges */
    .badge {
        display: inline-block;
        padding: 3px 8px;
        font-size: 0.78rem;
        font-weight: 700;
        border-radius: 4px;
        text-transform: uppercase;
        margin-right: 6px;
        letter-spacing: 0.5px;
    }
    .badge-critical, .badge-high {
        background-color: #fee2e2;
        color: #b91c1c;
        border: 1px solid #f87171;
    }
    .badge-medium {
        background-color: #fef3c7;
        color: #b45309;
        border: 1px solid #fcd34d;
    }
    .badge-low {
        background-color: #e0f2fe;
        color: #0369a1;
        border: 1px solid #7dd3fc;
    }
    .badge-info {
        background-color: #f3f4f6;
        color: #374151;
        border: 1px solid #d1d5db;
    }
    .badge-scanner {
        background-color: #ede9fe;
        color: #6d28d9;
        border: 1px solid #c4b5fd;
    }

    /* Metric Card Styling */
    .metric-container {
        background: #ffffff;
        border: 1px solid #e5e7eb;
        border-radius: 8px;
        padding: 14px 18px;
        box-shadow: 0 1px 3px rgba(0,0,0,0.05);
    }
    
    /* Code location pill */
    .loc-pill {
        background: #f1f5f9;
        color: #334155;
        font-family: monospace;
        font-size: 0.85rem;
        padding: 2px 6px;
        border-radius: 4px;
        border: 1px solid #cbd5e1;
    }
    
    /* Advice box */
    .advice-card {
        background: #f8fafc;
        border-left: 4px solid #3b82f6;
        border-radius: 0 8px 8px 0;
        padding: 16px;
        margin-top: 10px;
    }
</style>
""", unsafe_allow_html=True)


# ---------------- SESSION STATE MANAGEMENT ----------------

if "token" not in st.session_state:
    st.session_state.token = None

if "scan_id" not in st.session_state:
    st.session_state.scan_id = None

if "scan_repo" not in st.session_state:
    st.session_state.scan_repo = ""

if "scan_findings" not in st.session_state:
    st.session_state.scan_findings = []

if "advice_cache" not in st.session_state:
    st.session_state.advice_cache = {}

if "advice_errors" not in st.session_state:
    st.session_state.advice_errors = {}

if "expanded_finding_ids" not in st.session_state:
    st.session_state.expanded_finding_ids = set()

if "history_scans" not in st.session_state:
    st.session_state.history_scans = []


# ---------------- HELPER FUNCTIONS ----------------

def get_auth_headers():
    if st.session_state.token:
        return {"Authorization": f"Bearer {st.session_state.token}"}
    return {}


def fetch_scan_history():
    try:
        res = httpx.get(
            f"{API_URL}/scans/history",
            headers=get_auth_headers(),
            timeout=15
        )
        if res.status_code == 200:
            st.session_state.history_scans = res.json().get("scans", [])
    except Exception:
        pass


def fetch_findings_for_scan(scan_id: int):
    try:
        res = httpx.get(
            f"{API_URL}/scans/{scan_id}/results",
            headers=get_auth_headers(),
            timeout=30
        )
        if res.status_code == 200:
            data = res.json()
            st.session_state.scan_id = scan_id
            st.session_state.scan_repo = data.get("repository", "")
            st.session_state.scan_findings = data.get("findings", [])
            return True, data
        else:
            return False, res.json().get("detail", "Failed to retrieve findings")
    except httpx.RequestError as e:
        return False, f"Network error: {e}"


def request_ai_advice(finding_id: int):
    headers = get_auth_headers()
    try:
        res = httpx.post(
            f"{API_URL}/scans/findings/{finding_id}/advice",
            headers=headers,
            timeout=300
        )
        if res.status_code == 200:
            data = res.json()
            st.session_state.advice_cache[finding_id] = data["ai_advice"]
            st.session_state.advice_errors.pop(finding_id, None)
            st.session_state.expanded_finding_ids.add(finding_id)
            return True, None
        else:
            err_detail = res.json().get("detail", "AI advice request failed")
            st.session_state.advice_errors[finding_id] = err_detail
            st.session_state.expanded_finding_ids.add(finding_id)
            return False, err_detail
    except httpx.RequestError as err:
        msg = f"Network connection error: {err}"
        st.session_state.advice_errors[finding_id] = msg
        st.session_state.expanded_finding_ids.add(finding_id)
        return False, msg


# ---------------- AUTHENTICATION VIEW ----------------

if not st.session_state.token:
    st.markdown("## 🛡️ DevSecOps Vulnerability Scanner")
    st.markdown("Automated Static Analysis (SAST), Secret Scanning, Dependency Audit & Container Security with Gemini AI Advisor.")
    st.divider()

    auth_tab1, auth_tab2 = st.tabs(["🔐 Login", "📝 Create Account"])

    with auth_tab1:
        st.subheader("Login to your Account")
        with st.form("login_form"):
            email = st.text_input("Email Address", placeholder="user@example.com")
            password = st.text_input("Password", type="password", placeholder="••••••••")
            login_btn = st.form_submit_button("Sign In", use_container_width=True)

            if login_btn:
                if not email or not password:
                    st.warning("Please provide both email and password.")
                else:
                    try:
                        res = httpx.post(
                            f"{API_URL}/auth/login",
                            json={"email": email.strip(), "password": password},
                            timeout=15
                        )
                        if res.status_code == 200:
                            data = res.json()
                            st.session_state.token = data["access_token"]
                            st.success("Authentication successful! Loading dashboard...")
                            st.rerun()
                        else:
                            st.error(res.json().get("detail", "Invalid email or password."))
                    except httpx.RequestError:
                        st.error("Cannot connect to backend server. Make sure FastAPI is running on port 8001.")

    with auth_tab2:
        st.subheader("Register a New Account")
        with st.form("register_form"):
            reg_username = st.text_input("Username", placeholder="johndoe")
            reg_email = st.text_input("Email Address", placeholder="user@example.com")
            reg_password = st.text_input("Password", type="password", placeholder="Minimum 6 characters")
            reg_btn = st.form_submit_button("Register", use_container_width=True)

            if reg_btn:
                if not reg_username or not reg_email or not reg_password:
                    st.warning("All fields are required.")
                else:
                    try:
                        res = httpx.post(
                            f"{API_URL}/auth/register",
                            json={
                                "username": reg_username.strip(),
                                "email": reg_email.strip(),
                                "password": reg_password
                            },
                            timeout=15
                        )
                        if res.status_code == 200:
                            st.success("Account registered successfully! You can now log in.")
                        else:
                            st.error(res.json().get("detail", "Registration failed."))
                    except httpx.RequestError:
                        st.error("Cannot connect to backend server.")


# ---------------- LOGGED-IN DASHBOARD ----------------

else:
    headers = get_auth_headers()

    # Verify session & get user info
    try:
        user_res = httpx.get(f"{API_URL}/auth/me", headers=headers, timeout=10)
        if user_res.status_code != 200:
            st.session_state.token = None
            st.warning("Session expired. Please log in again.")
            st.rerun()
        current_user = user_res.json()
    except Exception:
        st.error("Cannot communicate with backend.")
        st.stop()

    # Sidebar Navigation & User Info
    st.sidebar.markdown(f"### 👤 {current_user['username']}")
    st.sidebar.caption(current_user["email"])
    if st.sidebar.button("🚪 Logout", use_container_width=True):
        st.session_state.token = None
        st.session_state.scan_id = None
        st.session_state.scan_repo = ""
        st.session_state.scan_findings = []
        st.session_state.advice_cache = {}
        st.session_state.advice_errors = {}
        st.session_state.expanded_finding_ids = set()
        st.session_state.history_scans = []
        st.rerun()

    st.sidebar.divider()
    page_nav = st.sidebar.radio(
        "Navigation",
        ["🔍 Security Scanner", "📊 Scan Results & AI Advisor", "📜 Scan History"],
        index=1 if st.session_state.scan_findings else 0
    )

    fetch_scan_history()

    # ==========================================
    # VIEW 1: SECURITY SCANNER
    # ==========================================
    if page_nav == "🔍 Security Scanner":
        st.title("🛡️ Launch New Security Scan")
        st.write("Submit a public GitHub repository to perform static vulnerability scans (Bandit), secret leak detection (Gitleaks), dependency checks (Trivy), and Dockerfile security auditing.")

        with st.container():
            repo_input = st.text_input(
                "GitHub Repository URL",
                value=st.session_state.scan_repo or "",
                placeholder="https://github.com/owner/repository"
            )

            col1, col2 = st.columns([1, 4])
            with col1:
                submit_scan = st.button("🚀 Start Scan", use_container_width=True, type="primary")

            if submit_scan:
                if not repo_input.strip():
                    st.warning("Please provide a valid GitHub repository URL.")
                else:
                    with st.spinner("Validating repository URL..."):
                        try:
                            val_res = httpx.post(
                                f"{API_URL}/scans/validate",
                                headers=headers,
                                json={"repo_url": repo_input.strip()},
                                timeout=30
                            )
                            if val_res.status_code == 200:
                                scan_data = val_res.json()
                                new_scan_id = scan_data["scan_id"]
                                st.session_state.scan_id = new_scan_id
                                st.session_state.scan_repo = repo_input.strip()
                                st.session_state.scan_findings = []
                                st.session_state.advice_cache = {}
                                st.session_state.advice_errors = {}
                                st.session_state.expanded_finding_ids = set()

                                st.success(f"Repository validated! Initiating scan #{new_scan_id}...")

                                with st.spinner("Executing SAST, Secret, Dependency & Docker scanners... (this may take 15-45s)"):
                                    run_res = httpx.post(
                                        f"{API_URL}/scans/{new_scan_id}/run",
                                        headers=headers,
                                        timeout=300
                                    )
                                    if run_res.status_code == 200:
                                        fetch_findings_for_scan(new_scan_id)
                                        fetch_scan_history()
                                        st.success(f"Scan #{new_scan_id} completed successfully! Found {len(st.session_state.scan_findings)} issues.")
                                        st.info("Switching to 'Scan Results & AI Advisor' view...")
                                        st.rerun()
                                    else:
                                        err_msg = run_res.json().get("detail", "Scan execution failed")
                                        st.error(f"Scan failed: {err_msg}")
                            else:
                                st.error(val_res.json().get("detail", "Repository validation failed."))
                        except httpx.RequestError as e:
                            st.error(f"Connection error: {e}")

        # Quick stats on previous scans
        st.divider()
        st.subheader("Recent Scans Overview")
        if st.session_state.history_scans:
            recents = st.session_state.history_scans[:5]
            cols = st.columns(min(len(recents), 4))
            for idx, sc in enumerate(recents[:4]):
                with cols[idx]:
                    st.metric(
                        label=f"Scan #{sc['scan_id']} ({sc['status']})",
                        value=f"{sc['total_findings']} Findings",
                        delta=sc['repository'].split('/')[-1] if '/' in sc['repository'] else sc['repository']
                    )
        else:
            st.info("No prior scans found. Submit your first repository above!")

    # ==========================================
    # VIEW 2: SCAN RESULTS & AI ADVISOR
    # ==========================================
    elif page_nav == "📊 Scan Results & AI Advisor":
        st.title("📊 Vulnerability Findings & AI Remediation")

        if not st.session_state.scan_id:
            st.info("No scan selected. Please launch a scan from the 'Security Scanner' tab or pick a past scan from 'Scan History'.")
            st.stop()

        # Scan Header Info
        header_col1, header_col2, header_col3 = st.columns([3, 1, 1])
        with header_col1:
            st.markdown(f"**Repository:** `{st.session_state.scan_repo}` &nbsp; | &nbsp; **Scan ID:** `#{st.session_state.scan_id}`")
        with header_col2:
            if st.button("🔄 Refresh Findings", use_container_width=True):
                fetch_findings_for_scan(st.session_state.scan_id)
                st.rerun()
        with header_col3:
            if st.button("➕ New Scan", use_container_width=True):
                st.session_state.scan_id = None
                st.session_state.scan_findings = []
                st.rerun()

        findings = st.session_state.scan_findings

        if not findings:
            st.success("🎉 No vulnerabilities or security misconfigurations detected in this repository!")
        else:
            # Metrics Overview
            high_count = sum(1 for f in findings if str(f.get("severity")).upper() in ["HIGH", "CRITICAL"])
            med_count = sum(1 for f in findings if str(f.get("severity")).upper() == "MEDIUM")
            low_count = sum(1 for f in findings if str(f.get("severity")).upper() in ["LOW", "INFO"])
            scanners_used = sorted(list(set(str(f.get("scanner", "General")) for f in findings)))

            m_col1, m_col2, m_col3, m_col4 = st.columns(4)
            m_col1.metric("Total Findings", len(findings))
            m_col2.metric("🔴 High / Critical", high_count)
            m_col3.metric("🟠 Medium", med_count)
            m_col4.metric("🟡 Low / Info", low_count)

            st.divider()

            # Filter & Control Bar
            f_col1, f_col2, f_col3, f_col4 = st.columns([2, 1, 1, 1])

            with f_col1:
                search_query = st.text_input("🔍 Search findings (title, path, description)", placeholder="e.g. subprocess, token, requests...")

            with f_col2:
                sev_options = ["ALL", "HIGH", "MEDIUM", "LOW"]
                selected_sev = st.selectbox("Filter by Severity", sev_options, index=0)

            with f_col3:
                scanner_options = ["ALL"] + scanners_used
                selected_scanner = st.selectbox("Filter by Scanner", scanner_options, index=0)

            with f_col4:
                st.write("&nbsp;")
                btn_c1, btn_c2 = st.columns(2)
                with btn_c1:
                    if st.button("Expand All", use_container_width=True):
                        st.session_state.expanded_finding_ids = {f["id"] for f in findings}
                        st.rerun()
                with btn_c2:
                    if st.button("Collapse", use_container_width=True):
                        st.session_state.expanded_finding_ids = set()
                        st.rerun()

            # Filter findings logic
            filtered_findings = findings
            if selected_sev != "ALL":
                filtered_findings = [f for f in filtered_findings if str(f.get("severity")).upper() == selected_sev]
            if selected_scanner != "ALL":
                filtered_findings = [f for f in filtered_findings if str(f.get("scanner")) == selected_scanner]
            if search_query.strip():
                q = search_query.strip().lower()
                filtered_findings = [
                    f for f in filtered_findings
                    if q in str(f.get("title", "")).lower()
                    or q in str(f.get("file_path", "")).lower()
                    or q in str(f.get("description", "")).lower()
                ]

            st.caption(f"Showing **{len(filtered_findings)}** of **{len(findings)}** findings")

            # Findings list
            for idx, finding in enumerate(filtered_findings):
                f_id = finding["id"]
                sev = str(finding.get("severity", "LOW")).upper()
                scanner_name = finding.get("scanner", "Scanner")
                file_path = finding.get("file_path") or "Unknown"
                line_no = finding.get("line_number")
                loc_str = f"{file_path}:{line_no}" if line_no else file_path

                # Determine badge style
                sev_icon = "🔴" if sev in ["HIGH", "CRITICAL"] else "🟠" if sev == "MEDIUM" else "🟡"
                header_text = f"{sev_icon} [{sev}] #{f_id} - {finding.get('title', 'Security Finding')} ({scanner_name})"

                # Persistent expander state:
                # Expander remains open if ID is in expanded_finding_ids OR if advice exists/failed
                is_open = (
                    f_id in st.session_state.expanded_finding_ids
                    or f_id in st.session_state.advice_cache
                    or f_id in st.session_state.advice_errors
                )

                with st.expander(header_text, expanded=is_open):
                    info_col1, info_col2, info_col3 = st.columns([2, 2, 1])
                    with info_col1:
                        st.markdown(f"**Scanner:** `{scanner_name}`")
                    with info_col2:
                        st.markdown(f"**Location:** `{loc_str}`")
                    with info_col3:
                        st.markdown(f"**Severity:** `{sev}`")

                    st.markdown(f"**Description:** {finding.get('description') or 'No description provided.'}")

                    st.markdown("---")

                    # AI ADVICE SECTION FOR THIS FINDING
                    has_advice = f_id in st.session_state.advice_cache
                    has_error = f_id in st.session_state.advice_errors

                    advice_col1, advice_col2 = st.columns([1, 4])

                    if not has_advice:
                        with advice_col1:
                            btn_label = "✨ Get AI Fix Advice" if not has_error else "🔄 Retry AI Advice"
                            if st.button(
                                btn_label,
                                key=f"btn_advice_{st.session_state.scan_id}_{f_id}",
                                use_container_width=True,
                                type="secondary" if not has_error else "primary"
                            ):
                                with st.spinner("🤖 Consulting Gemini AI Advisor..."):
                                    ok, err = request_ai_advice(f_id)
                                    if ok:
                                        st.success("AI advice generated!")
                                    st.rerun()

                        if has_error:
                            err_msg = st.session_state.advice_errors[f_id]
                            st.warning(
                                f"⚠️ **AI Service Notice:** {err_msg}\n\n"
                                "Your scan data is intact. High demand spikes are temporary — click **Retry AI Advice** above to try again."
                            )

                    else:
                        advice = st.session_state.advice_cache[f_id]

                        # AI Advice Tabs
                        adv_t1, adv_t2, adv_t3, adv_t4 = st.tabs([
                            "💡 Issue & Impact",
                            "🛠️ Recommended Fix",
                            "💻 Corrected Code",
                            "✅ Verification & Notes"
                        ])

                        with adv_t1:
                            st.markdown("#### What is this issue?")
                            st.info(advice.get("issue_explanation", "No explanation available."))
                            st.markdown("#### Potential Security Impact")
                            st.error(advice.get("potential_impact", "No impact analysis available."))

                        with adv_t2:
                            st.markdown("#### How to remediate")
                            st.markdown(advice.get("recommended_fix", "No fix instructions available."))

                        with adv_t3:
                            st.markdown("#### Corrected Code Example")
                            code_fix = advice.get("corrected_code", "").strip()
                            if code_fix:
                                st.code(code_fix, language="python" if file_path.endswith(".py") else "text")
                            else:
                                st.caption("No specific code replacement required; follow recommended steps above.")

                        with adv_t4:
                            st.markdown("#### Verification Checklist")
                            steps = advice.get("verification_steps", [])
                            if steps:
                                for s in steps:
                                    st.markdown(f"- [ ] {s}")
                            else:
                                st.write("Review configuration and re-run scanner to verify.")

                            if advice.get("additional_notes"):
                                st.markdown("#### Additional Notes")
                                st.caption(advice.get("additional_notes"))

                        # Subtle button to refresh advice if desired
                        if st.button("🔄 Regenerate Advice", key=f"regen_{st.session_state.scan_id}_{f_id}"):
                            with st.spinner("Regenerating AI advice..."):
                                ok, err = request_ai_advice(f_id)
                                st.rerun()

    # ==========================================
    # VIEW 3: SCAN HISTORY
    # ==========================================
    elif page_nav == "📜 Scan History":
        st.title("📜 Scan History & Past Reports")
        st.write("Browse previous scans, review finding counts, and load full diagnostic reports.")

        if not st.session_state.history_scans:
            st.info("No scan history recorded yet.")
        else:
            for sc in st.session_state.history_scans:
                with st.container():
                    sc_id = sc["scan_id"]
                    repo = sc["repository"]
                    status = sc["status"]
                    total = sc["total_findings"]
                    created = sc.get("created_at") or "Unknown"

                    try:
                        dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                        date_str = dt.strftime("%b %d, %Y - %H:%M:%S")
                    except Exception:
                        date_str = created

                    h_c1, h_c2, h_c3, h_c4 = st.columns([3, 1, 1, 1])

                    with h_c1:
                        st.markdown(f"**Scan #{sc_id}** — `{repo}`")
                        st.caption(f"Created: {date_str}")

                    with h_c2:
                        st.markdown(f"**Findings:** `{total}`")

                    with h_c3:
                        status_color = "🟢" if status == "completed" else "🟡" if status == "running" else "⚪"
                        st.markdown(f"**Status:** {status_color} {status}")

                    with h_c4:
                        if st.button("🔍 Load Results", key=f"hist_load_{sc_id}", use_container_width=True):
                            with st.spinner(f"Loading scan #{sc_id}..."):
                                ok, res = fetch_findings_for_scan(sc_id)
                                if ok:
                                    st.session_state.advice_cache = {}
                                    st.session_state.advice_errors = {}
                                    st.session_state.expanded_finding_ids = set()
                                    st.success(f"Loaded Scan #{sc_id}!")
                                    st.rerun()
                                else:
                                    st.error(f"Could not load scan: {res}")

                    st.markdown("---")

# ---------------- FOOTER ----------------
st.caption("DevSecOps Scanner Platform | Bandit • Gitleaks • Trivy • Gemini AI")
