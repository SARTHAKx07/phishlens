import csv
import io
import streamlit as st
from database import clear_history, fetch_history, init_db, save_scan
from scanner import (
    analyze_url,
    decode_qr_from_bytes,
    extract_qr_from_pdf_bytes,
    parse_email_file,
)

st.set_page_config(page_title="PhishLens | Link & QR Checker", page_icon="🛡️", layout="wide")
init_db()

# Sidebar configuration & quick test presets
with st.sidebar:
    st.title("🛡️ PhishLens")
    st.caption("Simple Link, QR & Email Checker")
    st.divider()

    urlhaus_key = st.text_input(
        "URLhaus Threat Feed Key (Optional)",
        type="password",
        help="Paste a free Auth-Key from auth.abuse.ch to query live reported malware URLs.",
    )

    st.divider()
    st.markdown("**Quick Test Examples**")
    st.caption("Copy and test in the Link tab:")
    st.code("http://paypal.com.verify-login.xyz", language="text")
    st.code("http://185.220.101.4/account", language="text")


def render_result_card(result: dict, key_prefix: str):
    """Displays an interactive metric card, risk gauge, findings, and collapsible details."""
    verdict = result["verdict"]
    score = result["score"]
    age_text = f"{result['age_days']} days" if result["age_days"] is not None else "Unknown"

    with st.container(border=True):
        col1, col2, col3 = st.columns(3)
        col1.metric("Verdict", verdict)
        col2.metric("Risk Score", f"{score} / 100")
        col3.metric("Domain Age", age_text)

        st.progress(score / 100)

        if verdict == "DANGEROUS":
            st.error("🚨 High risk detected. Do not open this link or enter credentials.")
        elif verdict == "SUSPICIOUS":
            st.warning("⚠️ Suspicious indicators found. Verify the sender before proceeding.")
        else:
            st.success("✅ No common phishing indicators detected.")

        st.markdown("**Key Findings:**")
        for reason in result["reasons"]:
            st.write(f"- {reason}")

        with st.expander("🔍 Technical Inspection Details"):
            st.write(f"**Original Input:** `{result['original_url']}`")
            st.write(f"**Final Destination:** `{result['final_url']}`")
            st.write(f"**Extracted Host:** `{result['domain']}`")

        report_text = (
            f"PHISHLENS SECURITY REPORT\n"
            f"Verdict: {verdict} ({score}/100)\n"
            f"Checked Link: {result['original_url']}\n"
            f"Final Link: {result['final_url']}\n"
            f"Domain Age: {age_text}\n"
            f"Reasons:\n" + "\n".join(f"- {r}" for r in result["reasons"])
        )
        st.download_button(
            "⬇️ Download Safety Report (.txt)",
            report_text,
            file_name="phishlens_report.txt",
            key=f"dl_{key_prefix}",
        )


st.title("🛡️ PhishLens")
st.write("Check suspicious website links, QR codes inside images or PDFs, and saved `.eml` emails.")

tab1, tab2, tab3, tab4 = st.tabs(
    ["🔗 Check a Link", "📷 Scan QR (Image / PDF)", "📧 Inspect Email (.eml)", "📜 Scan History"]
)

# TAB 1: Direct URL Scanner
with tab1:
    url_input = st.text_input(
        "Enter or paste a website link",
        placeholder="https://example.com or http://paypa1.com",
    )
    if st.button("Check Link", type="primary") and url_input.strip():
        with st.status("Checking link safety...", expanded=True) as status:
            st.write("Unmasking redirects and checking HTTPS...")
            st.write("Querying WHOIS domain age and brand spoofing rules...")
            res = analyze_url(url_input.strip(), urlhaus_key)
            save_scan("Link", res)
            st.session_state["tab1_result"] = res
            status.update(label="Scan complete", state="complete", expanded=False)

    if "tab1_result" in st.session_state:
        render_result_card(st.session_state["tab1_result"], "tab1")

# TAB 2: Image, PDF & Camera QR Scanner
with tab2:
    scan_mode = st.radio(
        "Choose input method",
        ["📁 Upload Image / PDF", "📸 Scan with Camera"],
        horizontal=True,
    )

    if scan_mode == "📁 Upload Image / PDF":
        qr_upload = st.file_uploader(
            "Upload a QR screenshot or PDF document",
            type=["png", "jpg", "jpeg", "pdf"],
        )
        if qr_upload and st.button("Extract & Scan QR", type="primary"):
            file_bytes = qr_upload.read()
            is_pdf = qr_upload.name.lower().endswith(".pdf")

            with st.status("Scanning document for hidden QR codes...", expanded=True) as status:
                if is_pdf:
                    st.write("Rendering PDF pages in memory...")
                    qr_items = extract_qr_from_pdf_bytes(file_bytes)
                    source_label = "PDF QR"
                else:
                    st.write("Decoding image matrix...")
                    single_qr = decode_qr_from_bytes(file_bytes)
                    qr_items = [single_qr] if single_qr else []
                    source_label = "Image QR"

                results_list = []
                for item in qr_items:
                    if item.startswith("http"):
                        st.write(f"Analyzing extracted link: `{item}`")
                        analysis = analyze_url(item, urlhaus_key)
                        save_scan(source_label, analysis)
                        results_list.append({"raw": item, "analysis": analysis})
                    else:
                        results_list.append({"raw": item, "analysis": None})

                st.session_state["tab2_results"] = results_list
                status.update(label="QR scan complete", state="complete", expanded=False)

    else:
        camera_photo = st.camera_input(
            "Point your camera at a QR code and tap Take Photo",
            resolution="720p",
        )
        if camera_photo is not None:
            photo_bytes = camera_photo.getvalue()
            if photo_bytes != st.session_state.get("last_cam_bytes"):
                st.session_state["last_cam_bytes"] = photo_bytes
                with st.status("Reading QR code from camera...", expanded=True) as status:
                    single_qr = decode_qr_from_bytes(photo_bytes)
                    results_list = []
                    if single_qr:
                        if single_qr.startswith("http"):
                            st.write(f"Analyzing extracted link: `{single_qr}`")
                            analysis = analyze_url(single_qr, urlhaus_key)
                            save_scan("Camera QR", analysis)
                            results_list.append({"raw": single_qr, "analysis": analysis})
                        else:
                            results_list.append({"raw": single_qr, "analysis": None})

                    st.session_state["tab2_results"] = results_list
                    status.update(label="Camera scan complete", state="complete", expanded=False)

    if "tab2_results" in st.session_state:
        items = st.session_state["tab2_results"]
        if not items:
            st.error("No readable QR code was found. Hold the QR steady in bright lighting.")
        for idx, entry in enumerate(items):
            st.info(f"**Decoded QR Payload:** `{entry['raw']}`")
            if entry["analysis"]:
                render_result_card(entry["analysis"], f"tab2_{idx}")
            else:
                st.warning("This QR code contains plain text or a non-web action rather than a URL.")

# TAB 3: Email (.eml) Inspector
with tab3:
    eml_upload = st.file_uploader("Upload a saved email file (.eml)", type=["eml"])
    if eml_upload and st.button("Inspect Email", type="primary"):
        with st.status("Parsing email headers, links, and attachments...", expanded=True) as status:
            email_data = parse_email_file(eml_upload.read())
            analyzed_links = []
            for link in email_data["urls"][:10]:
                st.write(f"Checking link: `{link}`")
                res = analyze_url(link, urlhaus_key)
                save_scan("Email (.eml)", res)
                analyzed_links.append(res)

            st.session_state["tab3_data"] = {
                "meta": email_data,
                "results": analyzed_links,
            }
            status.update(label="Email scan complete", state="complete", expanded=False)

    if "tab3_data" in st.session_state:
        meta = st.session_state["tab3_data"]["meta"]
        results = st.session_state["tab3_data"]["results"]

        with st.container(border=True):
            st.write(f"**From:** `{meta['sender']}`")
            st.write(f"**Subject:** {meta['subject']}")
            if meta["auth_warning"]:
                st.warning(meta["auth_warning"])
            if meta["qr_urls"]:
                st.warning(f"Extracted {len(meta['qr_urls'])} hidden QR link(s) from email attachments!")

        if not results:
            st.info("No website links or QR codes were found inside this email.")
        for idx, res in enumerate(results):
            render_result_card(res, f"tab3_{idx}")

# TAB 4: Persistent Scan History
with tab4:
    history_rows = fetch_history()
    if not history_rows:
        st.info("No scans recorded yet. Run a check in any tab to populate your audit log.")
    else:
        total_scans = len(history_rows)
        dangerous_count = sum(1 for r in history_rows if r["verdict"] == "DANGEROUS")
        suspicious_count = sum(1 for r in history_rows if r["verdict"] == "SUSPICIOUS")

        m1, m2, m3 = st.columns(3)
        m1.metric("Total Scans Logged", total_scans)
        m2.metric("Dangerous Blocked", dangerous_count)
        m3.metric("Suspicious Flagged", suspicious_count)

        st.dataframe(
            history_rows,
            width="stretch",
            hide_index=True,
            column_config={
                "id": None,
                "scanned_at": "Timestamp",
                "source_type": "Source",
                "target_url": "Checked URL",
                "final_url": "Final Destination",
                "verdict": "Verdict",
                "score": st.column_config.ProgressColumn(
                    "Risk Score", min_value=0, max_value=100, format="%d/100"
                ),
                "findings": "Findings",
            },
        )

        csv_buffer = io.StringIO()
        writer = csv.DictWriter(csv_buffer, fieldnames=history_rows[0].keys())
        writer.writeheader()
        writer.writerows(history_rows)

        col_exp, col_clr = st.columns([1, 1])
        col_exp.download_button(
            "📥 Export History to CSV",
            csv_buffer.getvalue(),
            file_name="phishlens_audit_log.csv",
            mime="text/csv",
        )
        if col_clr.button("🗑️ Clear History"):
            clear_history()
            st.rerun()