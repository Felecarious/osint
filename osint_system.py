
import os
import sys
import re
import json
import socket
import subprocess
from datetime import datetime
from urllib.parse import urlparse


# ==========================================
# CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# ==========================================
# HELPER FUNCTIONS
# ==========================================

def safe_filename(value):
    """Convert input into a safe filename."""

    cleaned = re.sub(
        r"[^a-zA-Z0-9_.-]",
        "_",
        str(value).strip()
    )

    return cleaned[:80] or "report"


def validate_domain(domain):
    """Validate a domain name."""

    domain = domain.strip()

    if domain.startswith(("http://", "https://")):
        domain = urlparse(domain).hostname or ""

    domain = domain.lower().rstrip(".")

    if not domain or len(domain) > 253:
        raise ValueError("Invalid domain name.")

    pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z]{2,63}$"
    )

    if not re.fullmatch(pattern, domain):
        raise ValueError("Please enter a valid domain.")

    return domain


# ==========================================
# USERNAME LOOKUP
# ==========================================

def run_username_recon(target_name):
    """
    Run Sherlock for an account you own
    or are authorized to assess.

    Returns the raw output filename.
    """

    target_name = target_name.strip()

    if not re.fullmatch(
        r"[A-Za-z0-9_.-]{1,40}",
        target_name
    ):
        print("[ERROR] Invalid username.")
        return None

    output_filename = os.path.join(
        BASE_DIR,
        f"{safe_filename(target_name)}_raw.txt"
    )

    command = [
        sys.executable,
        "-m",
        "sherlock_project",
        target_name,
        "--print-found"
    ]

    print(
        f"[*] Starting authorized username lookup: {target_name}"
    )

    try:

        result = subprocess.run(
            command,
            cwd=BASE_DIR,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            check=False
        )

        # Save Sherlock output ourselves.
        with open(
            output_filename,
            "w",
            encoding="utf-8"
        ) as file:

            file.write(result.stdout or "")

            if result.stderr:
                file.write("\n--- STDERR ---\n")
                file.write(result.stderr)

        if result.returncode != 0:

            print(
                f"[ERROR] Sherlock exited with code "
                f"{result.returncode}"
            )

            print(result.stderr)
            return None

        if os.path.isfile(output_filename):

            print(
                f"[SUCCESS] Raw output saved: {output_filename}"
            )

            return output_filename

        print("[ERROR] Raw output file was not created.")
        return None

    except subprocess.TimeoutExpired:

        print("[ERROR] Username lookup timed out.")
        return None

    except FileNotFoundError:

        print(
            "[ERROR] Sherlock is not installed in this "
            "Python environment."
        )

        return None

    except OSError as error:

        print(f"[ERROR] Could not save raw output: {error}")
        return None

    except Exception as error:

        print(f"[ERROR] Username lookup failed: {error}")
        return None


# ==========================================
# BASIC DNS LOOKUP
# ==========================================

def run_advanced_network_recon(target_domain):
    """
    Retrieve basic public DNS information for
    a domain you own or are authorized to assess.
    """

    try:

        domain = validate_domain(target_domain)

        print(f"[*] Checking DNS information for: {domain}")

        payload = {
            "domain": domain,
            "timestamp": datetime.now().isoformat(),
            "ip_addresses": [],
            "reverse_dns": [],
            "dns_records": {
                "MX": [],
                "NS": [],
                "TXT": []
            },
            "errors": []
        }

        # ----------------------------------
        # IP ADDRESS LOOKUP
        # ----------------------------------

        try:

            addresses = socket.getaddrinfo(
                domain,
                None,
                type=socket.SOCK_STREAM
            )

            payload["ip_addresses"] = sorted({
                item[4][0]
                for item in addresses
            })

        except socket.gaierror as error:

            payload["errors"].append(
                f"IP lookup failed: {error}"
            )

        # ----------------------------------
        # REVERSE DNS
        # ----------------------------------

        for ip_address in payload["ip_addresses"]:

            try:

                hostname = socket.gethostbyaddr(
                    ip_address
                )[0]

                payload["reverse_dns"].append({
                    "ip": ip_address,
                    "hostname": hostname
                })

            except socket.herror:
                pass

        # ----------------------------------
        # MX, NS AND TXT RECORDS
        # ----------------------------------

        try:

            import dns.resolver

            resolver = dns.resolver.Resolver()
            resolver.lifetime = 5

            for record_type in ("MX", "NS", "TXT"):

                try:

                    answers = resolver.resolve(
                        domain,
                        record_type
                    )

                    payload["dns_records"][record_type] = [
                        str(answer)
                        for answer in answers
                    ]

                except Exception as error:

                    payload["errors"].append(
                        f"{record_type} lookup: {error}"
                    )

        except ImportError:

            payload["errors"].append(
                "Install dnspython to enable MX, NS and TXT lookups."
            )

        return payload

    except ValueError as error:

        return {
            "error": str(error)
        }

    except Exception as error:

        return {
            "error": f"DNS lookup failed: {error}"
        }


# ==========================================
# REPORT GENERATOR
# ==========================================

def generate_system_report(
    target_name,
    module_type="username",
    network_payload=None,
    raw_file=None
):
    """
    Generate a JSON report.

    raw_file is included for compatibility
    with the Streamlit app.py.
    """

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    safe_target = safe_filename(target_name)

    # ----------------------------------
    # USERNAME REPORT
    # ----------------------------------

    if module_type == "username":

        results = []

        if raw_file:

            raw_path = raw_file

            if not os.path.isabs(raw_path):

                raw_path = os.path.join(
                    BASE_DIR,
                    raw_path
                )

            if os.path.isfile(raw_path):

                try:

                    with open(
                        raw_path,
                        "r",
                        encoding="utf-8",
                        errors="replace"
                    ) as file:

                        content = file.read()

                    # Remove terminal color/control codes.
                    content = re.sub(
                        r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])",
                        "",
                        content
                    )

                    # Extract Sherlock result lines.
                    for line in content.splitlines():

                        match = re.search(
                            r"\[\+\]\s*(.+?):\s*(https?://\S+)",
                            line
                        )

                        if match:

                            website = match.group(1).strip()

                            url = match.group(2).rstrip(
                                ".,;)]}"
                            )

                            results.append({
                                "website": website,
                                "url": url
                            })

                    # Remove duplicate URLs.
                    unique_results = []
                    seen_urls = set()

                    for item in results:

                        if item["url"] not in seen_urls:

                            seen_urls.add(item["url"])
                            unique_results.append(item)

                    results = unique_results

                except OSError as error:

                    print(
                        f"[ERROR] Could not read raw file: {error}"
                    )

            else:

                print(
                    f"[ERROR] Raw file not found: {raw_path}"
                )

        else:

            print("[WARNING] No raw file was supplied.")

        report_data = {
            "report_type": "username",
            "target": target_name,
            "generated_at": timestamp,
            "source_file": os.path.basename(raw_file)
            if raw_file else None,
            "result_count": len(results),
            "results": results
        }

        output_filename = (
            f"SYSTEM_REPORT_USER_{safe_target}_{timestamp}.json"
        )

    # ----------------------------------
    # NETWORK REPORT
    # ----------------------------------

    elif module_type == "network":

        report_data = {
            "report_type": "network",
            "target": target_name,
            "generated_at": timestamp,
            "results": network_payload or {}
        }

        output_filename = (
            f"SYSTEM_REPORT_INFRA_{safe_target}_{timestamp}.json"
        )

    else:

        raise ValueError(
            f"Unsupported module type: {module_type}"
        )

    # ----------------------------------
    # SAVE JSON REPORT
    # ----------------------------------

    output_path = os.path.join(
        BASE_DIR,
        output_filename
    )

    try:

        with open(
            output_path,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                report_data,
                file,
                indent=4,
                ensure_ascii=False
            )

        print(
            f"[SUCCESS] Report saved: {output_path}"
        )

        if module_type == "username":

            print(
                f"[SUCCESS] Website matches recorded: "
                f"{len(results)}"
            )

        return output_path

    except OSError as error:

        print(
            f"[ERROR] Could not save report: {error}"
        )

        return None


# ==========================================
# DIRECT SCRIPT TEST
# ==========================================

if __name__ == "__main__":

    print("=" * 45)
    print("       ENTERPRISE OSINT SYSTEM")
    print("=" * 45)

    print("1. Username lookup")
    print("2. Basic DNS lookup")

    choice = input("Select module: ").strip()

    if choice == "1":

        username = input(
            "Enter an account username you own: "
        ).strip()

        raw_file = run_username_recon(username)

        if raw_file:

            report = generate_system_report(
                username,
                module_type="username",
                raw_file=raw_file
            )

            print("Report:", report)

    elif choice == "2":

        domain = input(
            "Enter an authorized domain: "
        ).strip()

        payload = run_advanced_network_recon(domain)

        if payload and "error" not in payload:

            report = generate_system_report(
                domain,
                module_type="network",
                network_payload=payload
            )

            print("Report:", report)

        else:

            print("DNS lookup failed:", payload)

    else:

        print("Invalid selection.")
