import json
import os
import csv
from jinja2 import Environment, FileSystemLoader


# -------------------------------------------------
# AGGREGATE RESULTS (PASSIVE + ACTIVE)
# -------------------------------------------------
def aggregate_results(passive_results=None, active_results=None):
    passive_results = passive_results or []
    active_results = active_results or []

    findings = []

    # Passive findings
    for p in passive_results:
        url = p.get("url")
        for f in p.get("header_findings", []):
            findings.append({
                "url": url,
                "type": "header",
                "name": f.get("name"),
                "status": f.get("status"),
                "details": f.get("details")
            })

        for f in p.get("cookie_findings", []):
            findings.append({
                "url": url,
                "type": "cookie",
                "name": f.get("cookie"),
                "status": ",".join(f.get("issues", [])),
                "details": "Cookie flag issues"
            })

    # Active findings
    for a in active_results:
        url = a.get("url")
        for f in a.get("vulnerabilities", []):
            findings.append({
                "url": url,
                "type": "active",
                "name": f.get("type"),
                "severity": "medium",
                "details": f.get("payload")
            })

    return {
        "passive_results": passive_results,
        "active_results": active_results,
        "findings": findings,
        "total_findings": len(findings)
    }


# -------------------------------------------------
# SAVE JSON REPORT
# -------------------------------------------------
def save_as_json(results, path):
    folder = os.path.dirname(path)
    if folder and not os.path.exists(folder):
        os.makedirs(folder)

    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=4)

    return path


# -------------------------------------------------
# SAVE CSV REPORT
# -------------------------------------------------
def save_as_csv(results, path):
    fields = ["url", "type", "name", "status", "severity", "details"]

    folder = os.path.dirname(path)
    if folder and not os.path.exists(folder):
        os.makedirs(folder)

    with open(path, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fields)
        writer.writeheader()

        for row in results.get("findings", []):
            writer.writerow(row)

    return path


# -------------------------------------------------
# RENDER HTML REPORT
# -------------------------------------------------
def render_html_report(aggregated_results, template_dir, template_file, out_path, meta=None):
    env = Environment(loader=FileSystemLoader(template_dir), autoescape=True)
    template = env.get_template(template_file)

    html = template.render(aggregated=aggregated_results, meta=meta or {})

    folder = os.path.dirname(out_path)
    if folder and not os.path.exists(folder):
        os.makedirs(folder)

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)

    return out_path


# -------------------------------------------------
# RENDER TEXT REPORT
# -------------------------------------------------
def render_text_report(aggregated_results, output_path, meta=None):
    lines = [
        "=== DV-WebScanPro Report ===",
        f"Generated On: {meta.get('generated_on') if meta else 'N/A'}",
        f"Scan Mode: {meta.get('scan_mode') if meta else 'N/A'}",
        f"Targets: {', '.join(meta.get('targets')) if meta else 'N/A'}",
        f"Total Findings: {len(aggregated_results.get('findings', []))}",
        "\n--- Findings ---\n"
    ]

    for f in aggregated_results.get("findings", []):
        lines.append(f"- {f}")

    text = "\n".join(lines)

    folder = os.path.dirname(output_path)
    if folder and not os.path.exists(folder):
        os.makedirs(folder)

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(text)

    return output_path
