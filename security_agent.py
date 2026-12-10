import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from google import genai
from google.genai import types
from google.genai.errors import APIError

AGENT_TRACES = []

MODEL_FALLBACK_CHAIN = [
    "gemini-3.5-flash-lite",
    "gemini-3.8-flash",
    "gemini-4-hydrogen",
    "gemini-3.6-flash",
    "gemini-2.5-flash-lite",
]

# ---------------------------------------------------------------------------
# 1. Preloading Helpers (Critical, High, Medium, Low, Info)
# ---------------------------------------------------------------------------

def normalize_severity(raw_severity: str) -> str:
    """
    Preserves exact Semgrep severity categories: Critical, High, Medium, Low, or Info.
    """
    s = str(raw_severity).upper()
    if s == "CRITICAL":
        return "Critical"
    if s in ["ERROR", "HIGH"]:
        return "High"
    if s in ["WARNING", "WARN", "MEDIUM", "MED"]:
        return "Medium"
    if s == "INFO":
        return "Info"
    return "Low"

def preload_repository_context(target_dir: str = ".") -> dict:
    print(f"\n⚡ [PRELOAD] Scanning repository structure and running Semgrep upfront...")
    
    file_list = []
    for root, dirs, files in os.walk(target_dir):
        if any(skip in root for skip in [".git", "venv", ".venv", "__pycache__", "node_modules", "tests"]):
            continue
        for file in files:
            file_list.append(os.path.relpath(os.path.join(root, file), target_dir))

    cmd = ["semgrep", "scan", "--config=auto", "--json", "--quiet", target_dir]
    findings = []
    total_found = 0
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        data = json.loads(result.stdout)
        raw_results = data.get("results", [])
        total_found = len(raw_results)

        severity_rank = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Info": 5}
        
        sorted_matches = sorted(
            raw_results,
            key=lambda m: severity_rank.get(normalize_severity(m.get("extra", {}).get("severity", "LOW")), 6)
        )

        for match in sorted_matches[:8]:
            findings.append({
                "id": match.get("check_id"),
                "file": match.get("path"),
                "line": match.get("start", {}).get("line"),
                "message": match.get("extra", {}).get("message"),
                "severity": normalize_severity(match.get("extra", {}).get("severity", "LOW")),
            })
    except Exception as e:
        print(f"[PRELOAD ERROR] Semgrep failed: {e}")

    AGENT_TRACES.append({
        "step": 1,
        "tool": "preload_semgrep_and_tree",
        "action": f"Preloaded repository file tree ({len(file_list)} files) and Semgrep triage ({total_found} issues discovered).",
        "observation": f"Injected top {len(findings)} prioritized findings directly into Turn 1 prompt.",
        "args": {"target_dir": target_dir}
    })

    return {
        "total_files": len(file_list),
        "file_tree_sample": file_list[:40],
        "total_semgrep_issues": total_found,
        "prioritized_findings": findings
    }


# ---------------------------------------------------------------------------
# 2. Tools Available to Agent
# ---------------------------------------------------------------------------

def read_code_slice(path: str, target_line: int, window: int = 15) -> str:
    start_line = max(1, target_line - window)
    end_line = target_line + window

    print(f"\n[TOOL EXECUTION] 🛠️ Reading slice of '{path}' (lines {start_line}-{end_line})...")
    if not os.path.exists(path):
        return f"File '{path}' not found."

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        
        selected = lines[start_line - 1 : min(len(lines), end_line)]
        numbered = [f"{start_line + i}: {line}" for i, line in enumerate(selected)]
        obs = f"Extracted lines {start_line}-{min(len(lines), end_line)} for validation."

        AGENT_TRACES.append({
            "step": len(AGENT_TRACES) + 1,
            "tool": "read_code_slice",
            "action": f"Inspected slice around line {target_line} in '{path}'.",
            "observation": obs,
            "args": {"path": path, "target_line": target_line, "window": window}
        })
        return "".join(numbered)
    except Exception as e:
        return f"Error reading {path}: {str(e)}"


# ---------------------------------------------------------------------------
# 3. Agent Execution
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are an AppSec Senior Security Engineer Agent.
You are given PRELOADED static analysis findings.
1. Use `read_code_slice` to inspect the code around suspicious lines to verify data flow from untrusted input to dangerous sink.
2. Confirm true vulnerabilities and dismiss false alarms.
3. In the Executive Summary Table and Detailed Findings, use 'Critical', 'High', 'Medium', 'Low', or 'Info' for Severity matching the scanner findings.
4. Structure your response in clean Markdown starting directly with:

## 📊 Executive Summary Table
| Severity | Vulnerability | Description | Location | Status | Action Required |
| :--- | :--- | :--- | :--- | :--- | :--- |

## 📋 Detailed Findings & Remediations
For each verified issue:
- **Severity & Impact** (Critical, High, Medium, Low, or Info)
- **Location:** `file:line`
- **Root Cause Analysis**
- **Remediation Code Snippet**

### Dismissed False Positives
List dismissed items with justifications.
"""

def execute_with_fallback(client: genai.Client, prompt: str, max_retries_per_model: int = 2):
    config = types.GenerateContentConfig(
        system_instruction=SYSTEM_PROMPT,
        temperature=0.2,
        tools=[read_code_slice],
    )

    last_error = None
    for model_name in MODEL_FALLBACK_CHAIN:
        print(f"\n🔄 Attempting scan with model: `{model_name}`")
        for attempt in range(1, max_retries_per_model + 1):
            try:
                chat = client.chats.create(model=model_name, config=config)
                response = chat.send_message(prompt)
                print(f"✅ Success using model `{model_name}`.")
                return response, model_name
            except APIError as e:
                last_error = e
                if attempt < max_retries_per_model:
                    time.sleep(3)
            except Exception as e:
                last_error = e
                break

    raise RuntimeError(f"All models exhausted. Last error: {last_error}")


def run_agent(api_key: str, target_name: str, report_output_path: str):
    start_total_time = time.perf_counter()
    client = genai.Client(api_key=api_key)

    start_preload_time = time.perf_counter()
    preloaded = preload_repository_context(".")
    preload_duration = time.perf_counter() - start_preload_time

    prompt = f"""Target Codebase: {target_name}
Total Files: {preloaded['total_files']}
Total Raw Scanner Findings: {preloaded['total_semgrep_issues']}

Preloaded Critical Findings for Investigation:
{json.dumps(preloaded['prioritized_findings'], indent=2)}

Inspect the code context around these findings using `read_code_slice` and output the final Security Audit Report using appropriate Critical, High, Medium, Low, or Info severities."""

    start_llm_time = time.perf_counter()
    try:
        response, successful_model = execute_with_fallback(client, prompt)
    except Exception as e:
        print(f"\n🚨 Critical Failure: {e}", file=sys.stderr)
        sys.exit(1)
    llm_duration = time.perf_counter() - start_llm_time
    total_duration = time.perf_counter() - start_total_time

    prompt_tokens = "N/A"
    candidate_tokens = "N/A"
    total_tokens = "N/A"
    
    if hasattr(response, "usage_metadata") and response.usage_metadata:
        um = response.usage_metadata
        prompt_tokens = f"{getattr(um, 'prompt_token_count', 0):,}"
        candidate_tokens = f"{getattr(um, 'candidates_token_count', 0):,}"
        total_tokens = f"{getattr(um, 'total_token_count', 0):,}"

    llm_text = response.text if response.text else "_No report content generated._"
    if "## 📊 Executive Summary Table" in llm_text:
        llm_text = "## 📊 Executive Summary Table" + llm_text.split("## 📊 Executive Summary Table", 1)[1]

    parts = llm_text.split("## 📋 Detailed Findings & Remediations", 1) if "## 📋 Detailed Findings & Remediations" in llm_text else [llm_text, ""]
    summary_part = parts[0].strip()
    detailed_part = ("## 📋 Detailed Findings & Remediations" + parts[1]) if len(parts) > 1 else ""

    final_output = f"# 🛡️ Security Audit Report\n\n> **Scanned Target:** `{target_name}`\n\n{summary_part}\n\n---\n\n## 🔍 Agent Reasoning & Tool Traces\n\n"
    for t in AGENT_TRACES:
        final_output += f"### Step {t['step']}: `{t['tool']}`\n- **Action:** {t['action']}\n- **Observation:** {t['observation']}\n\n"

    final_output += f"---\n\n{detailed_part}\n\n---\n\n"
    final_output += "### ℹ️ Audit Metadata\n"
    final_output += f"- **LLM Engine:** `{successful_model}`\n"
    final_output += f"- **Total Execution Time:** `{total_duration:.2f}s` (Preload: `{preload_duration:.2f}s` | LLM Analysis: `{llm_duration:.2f}s`)\n"
    final_output += f"- **Token Consumption:** `{total_tokens} tokens` (Prompt: `{prompt_tokens}` | Response: `{candidate_tokens}`)\n"

    print("\n" + "=" * 70)
    print(f"📝 GENERATED REPORT PREVIEW (Time: {total_duration:.2f}s | Tokens: {total_tokens})")
    print("=" * 70)
    print(final_output)

    with open(report_output_path, "w", encoding="utf-8") as f:
        f.write(final_output)
    print("✅ Report generated with exact Semgrep severities at", report_output_path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", default=".")
    parser.add_argument("--repo", default=None)
    args = parser.parse_args()

    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        print("❌ Error: GEMINI_API_KEY not set.", file=sys.stderr)
        sys.exit(1)

    orig_dir = os.getcwd()
    report_path = os.path.join(orig_dir, "security_report.md")

    if args.repo:
        temp_dir = tempfile.mkdtemp(prefix="preload_scan_")
        try:
            subprocess.run(["git", "clone", "--depth", "1", args.repo, temp_dir], check=True)
            os.chdir(temp_dir)
            run_agent(api_key, args.repo, report_path)
        finally:
            os.chdir(orig_dir)
            shutil.rmtree(temp_dir, ignore_errors=True)
    else:
        abs_t = os.path.abspath(args.target)
        os.chdir(abs_t)
        try:
            run_agent(api_key, os.path.basename(abs_t) if abs_t != orig_dir else "Local Repository", report_path)
        finally:
            os.chdir(orig_dir)
