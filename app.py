
import streamlit as st
import os
import json
import inspect
import osint_system


# PAGE CONFIGURATION
st.set_page_config(
    page_title="Enterprise Suite",
    layout="wide"
)


# BACKEND DIAGNOSTICS
st.sidebar.title("🔷 Enterprise Suite")

with st.expander("Backend Diagnostics"):
    st.write("Backend file loaded:", osint_system.__file__)

    st.write(
        "Function signature:",
        str(inspect.signature(
            osint_system.generate_system_report
        ))
    )


# SIDEBAR NAVIGATION
module = st.sidebar.radio(
    "Select Intelligence Module",
    [
        "Username Tracker",
        "Domain / IP Recon",
        "Saved Reports Viewer"
    ]
)


# ---------------------------------
# USERNAME TRACKER
# ---------------------------------

if module == "Username Tracker":

    st.title("🔎 Enterprise OSINT System")
    st.caption(
        "Review publicly available username information "
        "for accounts you own or are authorized to assess."
    )

    target_username = st.text_input(
        "Username:",
        placeholder="Enter a username"
    )

    if st.button("Launch System Scan", type="primary"):

        if target_username:

            with st.spinner("Running username lookup..."):

                try:
                    raw_file = osint_system.run_username_recon(
                        target_username
                    )

                    if raw_file:

                        report_file = (
                            osint_system.generate_system_report(
                                target_username,
                                module_type="username",
                                raw_file=raw_file
                            )
                        )

                        if (
                            report_file
                            and os.path.exists(report_file)
                        ):

                            st.success(
                                "Report compiled successfully!"
                            )

                            with open(
                                report_file,
                                "r",
                                encoding="utf-8"
                            ) as file:

                                report_data = json.load(file)

                            st.json(report_data)

                        else:

                            st.error(
                                "Report generation failed."
                            )

                            st.write("Raw output:", raw_file)
                            st.write(
                                "Report returned:",
                                report_file
                            )
                            st.write(
                                "Working directory:",
                                os.getcwd()
                            )

                    else:
                        st.error(
                            "Username lookup did not produce an output file."
                        )

                except TypeError as e:
                    st.error(f"Backend function error: {e}")

                    st.write(
                        "Loaded backend:",
                        osint_system.__file__
                    )

                    st.write(
                        "Function signature:",
                        str(inspect.signature(
                            osint_system.generate_system_report
                        ))
                    )

                except Exception as e:
                    st.error(f"Unexpected error: {e}")

        else:
            st.warning("Please enter a username.")


# ---------------------------------
# DOMAIN / IP RECON
# ---------------------------------

elif module == "Domain / IP Recon":

    st.title("🌐 Infrastructure Information")
    st.caption(
        "Review basic public DNS information for domains "
        "you own or are authorized to assess."
    )

    target_domain = st.text_input(
        "Domain:",
        placeholder="e.g., example.com"
    )

    if st.button("Launch DNS Lookup", type="primary"):

        if target_domain:

            with st.spinner("Retrieving public DNS information..."):

                try:
                    payload = (
                        osint_system.run_advanced_network_recon(
                            target_domain
                        )
                    )

                    if payload:

                        report_file = (
                            osint_system.generate_system_report(
                                target_domain,
                                module_type="network",
                                network_payload=payload
                            )
                        )

                        if report_file:
                            st.success(
                                "Infrastructure report saved successfully!"
                            )
                            st.write("Report file:", report_file)
                        else:
                            st.warning(
                                "DNS results retrieved, but report saving failed."
                            )

                        st.subheader("DNS Results")
                        st.json(payload)

                    else:
                        st.error(
                            "Could not retrieve domain information."
                        )

                except Exception as e:
                    st.error(f"Lookup error: {e}")

        else:
            st.warning("Please enter a domain.")


# ---------------------------------
# SAVED REPORTS VIEWER
# ---------------------------------

elif module == "Saved Reports Viewer":

    st.title("📁 Archive Vault Explorer")

    st.caption(
        "View previously generated JSON reports."
    )

    all_files = os.listdir(os.getcwd())

    reports = sorted([
        file
        for file in all_files
        if (
            file.startswith("SYSTEM_REPORT_")
            and file.endswith(".json")
        )
    ])

    if reports:

        selected_file = st.selectbox(
            "Select Report:",
            reports
        )

        if selected_file:

            try:
                with open(
                    selected_file,
                    "r",
                    encoding="utf-8"
                ) as file:

                    data = json.load(file)

                st.success("Report loaded successfully.")
                st.json(data)

            except (OSError, json.JSONDecodeError) as e:
                st.error(f"Could not open report: {e}")

    else:
        st.info(
            "No saved reports found in the current project directory."
        )

