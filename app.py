import streamlit as st
from detector import analyze_url
from test_detector import SAMPLE_CASES

st.set_page_config(page_title="Phishing Detector", page_icon="🛡️", layout="centered")

st.markdown(
    """
    <style>
    .stApp { background-color: #E8F5E9; color: #1B5E20; }
    h1, h2, h3, p, label, .stMarkdown { color: #1B5E20 !important; }
    div[data-baseweb="input"] > div {
        border: 2px solid #66BB6A !important;
        border-radius: 10px !important;
        background-color: #FFFFFF !important;
    }
    div.stButton > button {
        background-color: #1B5E20 !important;
        color: #FFFFFF !important;
        border: none !important;
        border-radius: 10px !important;
        padding: 0.55rem 1.4rem !important;
        font-weight: 600 !important;
    }
    div.stButton > button:hover { background-color: #144718 !important; }
    .result-card {
        background-color: #FFFFFF;
        border: 2px solid #A5D6A7;
        border-radius: 14px;
        padding: 20px 24px;
        margin-top: 16px;
        box-shadow: 0 2px 8px rgba(27, 94, 32, 0.06);
    }
    .badge-ok {
        display: inline-block; background-color: #A5D6A7; color: #1B5E20;
        font-weight: 700; padding: 6px 14px; border-radius: 999px; font-size: 1rem;
    }
    .badge-warn {
        display: inline-block; background-color: #FFF3CD; color: #856404;
        border: 1px solid #FFCA28; font-weight: 700; padding: 6px 14px; border-radius: 999px; font-size: 1rem;
    }
    .badge-danger {
        display: inline-block; background-color: #FDECEA; color: #B71C1C;
        border: 1px solid #EF5350; font-weight: 700; padding: 6px 14px; border-radius: 999px; font-size: 1rem;
    }
    .risk-bar-bg {
        width: 100%; height: 10px; background-color: #E8F5E9;
        border-radius: 999px; margin: 14px 0; overflow: hidden;
    }
    .footer-note { font-size: 0.85rem; color: #2E7D32; margin-top: 18px; }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("🛡️ Phishing Detector")
tab_check, tab_eval = st.tabs(["Check a link", "How well does it work?"])

with tab_check:
    st.subheader("Is this link safe?")
    url_input = st.text_input(
        "Paste a website link below",
        placeholder="e.g. http://telen0r-bonus.xyz/claim",
        label_visibility="collapsed",
    )

    col1, col2 = st.columns([1, 2])
    with col1:
        check_clicked = st.button("Check", use_container_width=True)
    with col2:
        use_whois = st.checkbox("Check domain age (uses WHOIS lookup)", value=False)

    if check_clicked:
        if not url_input.strip():
            st.warning("Please paste a link first.")
        else:
            with st.spinner("Checking link..."):
                res = analyze_url(url_input, check_domain_age=use_whois)

            if res.verdict == "Looks OK":
                badge_class, bar_color, icon = "badge-ok", "#66BB6A", "✓"
            elif res.verdict == "Suspicious":
                badge_class, bar_color, icon = "badge-warn", "#FFA000", "!"
            else:
                badge_class, bar_color, icon = "badge-danger", "#D32F2F", "✕"

            reasons_html = "".join(f"<li style='margin-bottom:6px;'>{r}</li>" for r in res.reasons)

            st.markdown(
                f"""
                <div class="result-card">
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <span class="{badge_class}">{icon} {res.verdict}</span>
                        <span style="font-size:0.9rem; color:#2E7D32;">Risk score: <strong>{res.score}/100</strong></span>
                    </div>
                    <p style="margin-top:10px; font-weight:600; color:#1B5E20;">Domain: {res.domain}</p>
                    <div class="risk-bar-bg">
                        <div style="width:{max(8, res.score)}%; height:100%; background-color:{bar_color}; border-radius:999px;"></div>
                    </div>
                    <p style="margin-bottom:6px; font-weight:600;">Why:</p>
                    <ul style="margin-top:4px; padding-left:20px;">{reasons_html}</ul>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown(
        '<p class="footer-note">Checked on your computer. Nothing is sent to the internet (unless domain-age lookup is ticked).</p>',
        unsafe_allow_html=True,
    )

with tab_eval:
    st.subheader("How well does it work?")
    st.write(
        "The detector runs rule-based checks on the web address itself—looking for fake brand spellings, "
        "risky domain endings, raw IP addresses, shortened links, and suspicious login words."
    )
    correct = 0
    rows = []
    for sample_url, expected_safe in SAMPLE_CASES:
        result = analyze_url(sample_url)
        predicted_safe = result.verdict == "Looks OK"
        is_hit = predicted_safe == expected_safe
        if is_hit:
            correct += 1
        rows.append({
            "Sample Link": sample_url,
            "Expected": "Safe" if expected_safe else "Flagged",
            "Detector Verdict": result.verdict,
            "Match": "Pass" if is_hit else "Miss",
        })
    accuracy = round((correct / len(SAMPLE_CASES)) * 100)
    st.metric(label="Benchmark Accuracy on Sample Links", value=f"{accuracy}% ({correct}/{len(SAMPLE_CASES)})")
    st.dataframe(rows, use_container_width=True, hide_index=True)
