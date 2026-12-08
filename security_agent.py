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

# ---------------------------------------------------------------------------
# Global Execution Trace Store
# ---------------------------------------------------------------------------
AGENT_TRACES = []

# Prioritized model fallback chain
MODEL_FALLBACK_CHAIN = [
    "gemini-3.5-flash-lite",
    "gemini-3.8-flash",
    "gemini-4-hydrogen",
    "gemini-3.6-flash",
    "gemini-2.5-flash-lite",
]

# ---------------------------------------------------------------------------
# 1. Tool Definitions (Operating inside target directory)
# ---------------------------------------------------------------------------

def run_semgrep_scan(target_dir: str = ".") -> str:
    """
    Runs Semgrep rules on the repository and returns structured JSON findings.
    
    Args:
        target_dir: The directory path to scan (defaults to current target root '.').
    """
    print(f"\n[TOOL EXECUTION] 🛠️  Running Semgrep scan on '{target_dir}'...")
    cmd = [
        "semgrep", "scan",
        "--config=auto",
        "--json",
        "--quiet",
        target_dir
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        data = json.loads(result.stdout)
        
        findings = []
        for match in data.get("results", []):
            findings.append({
                "check_id": match.get("check_id"),
                "path": match.get("path"),
                "start_line": match.get("start", {}).get("line"),
                "end_line": match.get("end", {}).get("line"),
                "message": match.get("extra", {}).get("message"),
                "severity": match.get("extra", {}).get("severity"),
            })
        
        summary_finding = f"Discovered {len(findings)} potential security issue(s)."
        print(f"[TOOL RESULT] ✅ {summary_finding}")
        
        AGENT_TRACES.append({
            "step": len(AGENT_TRACES) + 1,
            "tool": "run_semgrep_scan",
            "action": f"Executed automated Semgrep rules on directory '{target_dir}'.",
            "args": {"target_dir": target_dir},
            "observation": summary_finding
        })

        return json.dumps(findings, indent=2)
    except Exception as e:
        err_msg = f"Error running Semgrep: {str(e)}"
        print(f"[TOOL ERROR] ❌ {err_msg}")
        AGENT_TRACES.append({
            "step": len(AGENT_TRACES) + 1,
            "tool": "run_semgrep_scan",
            "action": f"Attempted Semgrep scan on '{target_dir}'.",
            "args": {"target_dir": target_dir},
            "observation": err_msg
        })
        return err_msg


def read_file(path: str, start_line: int, end_line: int) -> str:
    """
    Reads a specific range of lines from a source file for context analysis.
    
    Args:
        path: Relative file path to read.
        start_line: The exact starting line number determined by the agent.
        end_line: The exact ending line number determined by the agent.
    """
    print(f"\n[TOOL EXECUTION] 🛠️  Reading '{path}' (lines {start_line}-{end_line})...")
    if not os.path.exists(path):
        err_msg = f"File '{path}' not found."
        print(f"[TOOL ERROR] ❌ {err_msg}")
        AGENT_TRACES.append({
            "step": len(AGENT_TRACES) + 1,
            "tool": "read_file",
            "action": f"Attempted to read '{path}' (lines {start_line}-{end_line}).",
            "args": {"path": path, "start_line": start_line, "end_line": end_line},
            "observation": err_msg
        })
        return err_msg
    
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        
        total_lines = len(lines)
        actual_start = max(1, start_line)
        actual_end = min(total_lines, end_line)

        selected = lines[actual_start - 1 : actual_end]
        numbered = [f"{actual_start + i}: {line}" for i, line in enumerate(selected)]
        content = "".join(numbered)
        
        obs = f"Retrieved lines {actual_start}-{actual_end} ({len(selected)} lines total)."
        print(f"[TOOL RESULT] ✅ {obs}")

        AGENT_TRACES.append({
            "step": len(AGENT_TRACES) + 1,
            "tool": "read_file",
            "action": f"Inspected '{path}' to analyze input data flow.",
            "args": {"path": path, "start_line": actual_start, "end_line": actual_end},
            "observation": obs
        })

        return content
    except Exception as e:
        err_msg = f"Error reading file {path}: {str(e)}"
        print(f"[TOOL ERROR] ❌ {err_msg}")
        AGENT_TRACES.append({
            "step": len(AGENT_TRACES) + 1,
            "tool": "read_file",
            "action": f"Read attempt on '{path}'.",
            "args": {"path": path, "start_line": start_line, "end_line": end_line},
            "observation": err_msg
        })
        return err_msg


def list_files(directory: str = ".") -> str:
    """
    Lists files in the target project to understand repository layout.
    
    Args:
        directory: The root directory to list files from.
    """
    print(f"\n[TOOL EXECUTION] 🛠️  Listing files in '{directory}'...")
    file_list = []
    for root, dirs, files in os.walk(directory):
        if ".git" in root or "venv" in root or "__pycache__" in root or "node_modules" in root:
            continue
        for file in files:
            file_list.append(os.path.relpath(os.path.join(root, file), directory))
    
    obs = f"Found {len(file_list)} files in repository."
    print(f"[TOOL RESULT] ✅ {obs}")

    AGENT_TRACES.append({
        "step": len(AGENT_TRACES) + 1,
        "tool": "list_files",
        "action": f"Surveyed repository structure under '{directory}'.",
        "args": {"directory": directory},
        "observation": obs
    })

    return "\n".join(file_list[:100])


# ---------------------------------------------------------------------------
# 2. Agent Execution with Resilient Fallback Loop
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are an automated AppSec Senior Security Engineer Agent.
Your process:
1. First, call `run_semgrep_scan` to discover potential security issues in the current target codebase.
2. Next, for flagged issues, call `read_file` with dynamic start_line and end_line values to inspect code context.
3. Determine whether each finding is a true positive or false positive.
4. Structure your response in clean Markdown. DO NOT include any introductory or concluding conversational filler. Start your response DIRECTLY with the heading `## 📊 Executive Summary Table`.

## 📊 Executive Summary Table
| Severity | Vulnerability | Description | Location | Status | Action Required |
| :--- | :--- | :--- | :--- | :--- | :--- |
| High / Med / Low | Issue Name | Brief 1-sentence risk summary | `path/file.py:line` | Confirmed / False Positive | Yes / No |

## 📋 Detailed Findings & Remediations
For each verified vulnerability:
- **Severity & Impact**
- **Location:** `file:line`
- **Root Cause Analysis**
- **Remediation Code Snippet**

### Dismissed False Positives
List any dismissed items with justifications.
"""

def execute_with_fallback(client: genai.Client, prompt: str, max_retries_per_model: int = 2):
    config = types.GenerateContentConfig(
        system_instruction=SYSTEM_PROMPT,
        temperature=0.2,
        tools=[run_semgrep_scan, read_file, list_files],
    )

    last_error = None

    for model_name in MODEL_FALLBACK_CHAIN:
        print(f"\n🔄 Attempting scan with model: `{model_name}`")
        for attempt in range(1, max_retries_per_model + 1):
            try:
                global AGENT_TRACES
                AGENT_TRACES = []

                chat = client.chats.create(
                    model=model_name,
                    config=config,
                )

                response = chat.send_message(prompt)
                print(f"✅ Success using model `{model_name}` on attempt {attempt}.")
                return response, model_name
            except APIError as e:
                last_error = e
                status_code = getattr(e, "code", None)
                print(f"⚠️  API Error with `{model_name}` (Attempt {attempt}/{max_retries_per_model}) [Status: {status_code}]: {e.message}")
                if attempt < max_retries_per_model:
                    wait_time = attempt * 3
                    print(f"⏳ Waiting {wait_time}s before retrying `{model_name}`...")
                    time.sleep(wait_time)
            except Exception as e:
                last_error = e
                print(f"⚠️  Error with `{model_name}`: {str(e)}")
                break

        print(f"❌ Moving to next fallback model in chain...")

    raise RuntimeError(f"All fallback models exhausted. Last error: {str(last_error)}")


def run_agent(api_key: str, target_name: str, report_output_path: str):
    client = genai.Client(api_key=api_key)
    
    print("=" * 70)
    print(f"🤖 Starting AI Security Agent on Target: {target_name}")
    print(f"📂 Active Working Directory: {os.getcwd()}")
    print("=" * 70)

    prompt = (
        f"Perform a complete security review of the project located in the current working directory ({target_name}). "
        "Use your tools to scan for vulnerabilities, inspect code files for context, "
        "and produce a final security report starting directly with the executive summary table."
    )

    try:
        response, successful_model = execute_with_fallback(client, prompt)
    except Exception as e:
        print(f"\n🚨 Critical Failure: {e}", file=sys.stderr)
        sys.exit(1)

    llm_text = response.text if response.text else "_No report content generated._"

    if "## 📊 Executive Summary Table" in llm_text:
        llm_text = "## 📊 Executive Summary Table" + llm_text.split("## 📊 Executive Summary Table", 1)[1]

    summary_part = ""
    detailed_part = ""

    if "## 📋 Detailed Findings & Remediations" in llm_text:
        parts = llm_text.split("## 📋 Detailed Findings & Remediations", 1)
        summary_part = parts[0].strip()
        detailed_part = "## 📋 Detailed Findings & Remediations" + parts[1]
    else:
        summary_part = llm_text.strip()
        detailed_part = ""

    # Assemble Final Report
    final_output = "# 🛡️ Security Audit Report\n\n"
    final_output += f"> **Scanned Target:** `{target_name}`\n\n"
    final_output += summary_part + "\n\n---\n\n"

    final_output += "## 🔍 Agent Reasoning & Tool Traces\n\n"
    if AGENT_TRACES:
        for t in AGENT_TRACES:
            final_output += f"### Step {t['step']}: `{t['tool']}`\n"
            final_output += f"- **Action:** {t['action']}\n"
            final_output += f"- **Observation:** {t['observation']}\n"
            final_output += f"- **Arguments Provided:**\n```json\n{json.dumps(t['args'], indent=2)}\n```\n\n"
    else:
        final_output += "_No tool calls recorded._\n\n"

    final_output += "---\n\n"

    if detailed_part:
        final_output += detailed_part + "\n\n---\n\n"

    final_output += "### ℹ️ Audit Metadata\n"
    final_output += f"- **LLM Engine:** `{successful_model}`\n"
    final_output += "- **Static Scanner:** Semgrep OSS (`auto` ruleset)\n"
    final_output += "- **Fallback Protection:** Active (5-model resilient chain)\n"

    print("\n" + "=" * 70)
    print(f"📝 GENERATED REPORT PREVIEW (Model: {successful_model})")
    print("=" * 70)
    print(final_output)

    with open(report_output_path, "w", encoding="utf-8") as f:
        f.write(final_output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AI-Powered Security Agent with Semgrep & Gemini")
    parser.add_argument("--target", default=".", help="Local path of the directory to scan")
    parser.add_argument("--repo", default=None, help="Remote Git repository URL to clone and scan")
    args = parser.parse_args()

    gemini_api_key = os.environ.get("GEMINI_API_KEY")
    if not gemini_api_key:
        print("❌ Error: GEMINI_API_KEY environment variable is not set.", file=sys.stderr)
        sys.exit(1)

    original_cwd = os.getcwd()
    report_file_path = os.path.join(original_cwd, "security_report.md")

    if args.repo:
        temp_dir = tempfile.mkdtemp(prefix="security_scan_target_")
        target_label = args.repo
        print(f"📥 Cloning remote repository '{args.repo}' into isolated sandbox '{temp_dir}'...")
        try:
            subprocess.run(["git", "clone", "--depth", "1", args.repo, temp_dir], check=True)
            # Switch process directory strictly into target sandbox
            os.chdir(temp_dir)
            run_agent(gemini_api_key, target_name=target_label, report_output_path=report_file_path)
        finally:
            os.chdir(original_cwd)
            shutil.rmtree(temp_dir, ignore_errors=True)
    else:
        abs_target = os.path.abspath(args.target)
        target_label = os.path.basename(abs_target) if abs_target != original_cwd else "Local Repository"
        os.chdir(abs_target)
        try:
            run_agent(gemini_api_key, target_name=target_label, report_output_path=report_file_path)
        finally:
            os.chdir(original_cwd)
