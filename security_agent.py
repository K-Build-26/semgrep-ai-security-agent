import json
import os
import subprocess
import sys
from google import genai
from google.genai import types


# ---------------------------------------------------------------------------
# 1. Tool Definitions
# ---------------------------------------------------------------------------

def run_semgrep_scan(target_dir: str = ".") -> str:
    """
    Runs Semgrep rules on the repository and returns structured JSON findings.
    """
    print(f"\n[TOOL EXECUTION] 🛠️  Running Semgrep on '{target_dir}'...")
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
        print(f"[TOOL RESULT] ✅ Semgrep scan complete. Found {len(findings)} potential issue(s).")
        return json.dumps(findings, indent=2)
    except Exception as e:
        err_msg = f"Error running Semgrep: {str(e)}"
        print(f"[TOOL ERROR] ❌ {err_msg}")
        return err_msg


def read_file(path: str, start_line: int, end_line: int) -> str:
    """
    Reads a specific range of lines from a source file.

    Args:
        path: Relative file path to read (e.g., 'app/vulnerable_app.py').
        start_line: The exact starting line number determined by the agent.
        end_line: The exact ending line number determined by the agent.
    """
    print(f"\n[TOOL EXECUTION] 🛠️ Reading '{path}' from line {start_line} to {end_line}...")
    if not os.path.exists(path):
        err_msg = f"File '{path}' not found."
        print(f"[TOOL ERROR] ❌ {err_msg}")
        return err_msg

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()

        # Guard against out-of-bound line numbers
        total_lines = len(lines)
        actual_start = max(1, start_line)
        actual_end = min(total_lines, end_line)

        selected = lines[actual_start - 1: actual_end]
        numbered = [f"{actual_start + i}: {line}" for i, line in enumerate(selected)]
        content = "".join(numbered)

        print(f"[TOOL RESULT] ✅ Successfully extracted lines {actual_start}-{actual_end} from '{path}'.")
        return content
    except Exception as e:
        err_msg = f"Error reading file {path}: {str(e)}"
        print(f"[TOOL ERROR] ❌ {err_msg}")
        return err_msg


def list_files(directory: str = ".") -> str:
    """
    Lists files in the project to understand repository layout.
    """
    print(f"\n[TOOL EXECUTION] 🛠️  Listing files in '{directory}'...")
    file_list = []
    for root, dirs, files in os.walk(directory):
        if ".git" in root or "venv" in root or "__pycache__" in root:
            continue
        for file in files:
            file_list.append(os.path.relpath(os.path.join(root, file), directory))
    print(f"[TOOL RESULT] ✅ Found {len(file_list)} files.")
    return "\n".join(file_list[:100])


TOOLS = {
    "run_semgrep_scan": run_semgrep_scan,
    "read_file": read_file,
    "list_files": list_files
}

# ---------------------------------------------------------------------------
# 2. Agent Loop Implementation
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are an automated AppSec Senior Security Engineer Agent.
Your process:
1. Always state your reasoning and rationale before making any tool call.
2. First, call `run_semgrep_scan` to discover potential security issues.
3. Next, use `read_file` to investigate the context around every flagged line.
4. Verify if untrusted inputs reach dangerous sinks without sanitization.
5. In your final response, provide a clean Markdown Security Audit Report containing:
   - Summary of verified vulnerabilities.
   - For each confirmed issue: Severity, File path, Line number, Root Cause, and a secure Code Patch.
   - Any false positives dismissed and the justification.
"""


def run_agent(api_key: str, max_iterations: int = 10):
    client = genai.Client(api_key=api_key)

    tools_config = [run_semgrep_scan, read_file, list_files]

    chat = client.chats.create(
        model="gemini-3.5-flash-lite",
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            temperature=0.2,
            tools=tools_config,
        )
    )

    prompt = (
        "Review this project for security issues. "
        "Explain your reasoning at each step, call the required tools, "
        "and generate a final security report with verified findings and fixes."
    )

    print("=" * 70)
    print("🤖 Security Agent Loop Initialized")
    print("=" * 70)

    response = chat.send_message(prompt)

    iteration = 0
    traces = []

    while iteration < max_iterations:
        iteration += 1
        print(f"\n{'=' * 25} [AGENT ITERATION {iteration}] {'=' * 25}")

        # Extract reasoning text if the model generated any thoughts
        step_reasoning = ""
        if response.text:
            step_reasoning = response.text.strip()
            print(f"\n🧠 [AGENT REASONING / THOUGHT]:\n{step_reasoning}\n")

        function_calls = response.function_calls
        if not function_calls:
            print("\n[AGENT] ✅ No further tool calls required. Final analysis complete.")
            break

        function_responses = []
        for call in function_calls:
            fn_name = call.name
            fn_args = dict(call.args or {})

            # Format detailed trace entry
            trace_entry = {
                "step": iteration,
                "reasoning": step_reasoning or "Investigating findings based on scan data.",
                "tool": fn_name,
                "args": fn_args
            }
            traces.append(trace_entry)

            print(f"🎯 [TOOL CALL]: `{fn_name}`")
            print(f"📥 [ARGUMENTS]: {json.dumps(fn_args, indent=2)}")

            # Execute tool
            tool_fn = TOOLS.get(fn_name)
            if tool_fn:
                tool_output = tool_fn(**fn_args)
            else:
                tool_output = f"Error: Tool '{fn_name}' is not recognized."

            function_responses.append(
                types.Part.from_function_response(
                    name=fn_name,
                    response={"result": tool_output}
                )
            )

        # Feed tool execution result back to Gemini
        response = chat.send_message(function_responses)

    # ---------------------------------------------------------------------------
    # 3. Assemble and Format Final Report
    # ---------------------------------------------------------------------------
    final_output = "# 🛡️ Security Audit Report\n\n"
    final_output += "## 🔍 Agent Reasoning & Tool Traces\n\n"

    if traces:
        for t in traces:
            final_output += f"### Iteration {t['step']}: Tool `{t['tool']}`\n"
            final_output += f"- **Agent Rationale:** {t['reasoning']}\n"
            final_output += f"- **Tool Called:** `{t['tool']}`\n"
            final_output += f"- **Arguments Provided:**\n```json\n{json.dumps(t['args'], indent=2)}\n```\n\n"
    else:
        final_output += "_No tool calls recorded._\n\n"

    final_output += "---\n\n## 📋 Final Vulnerability Assessment\n\n"
    final_output += response.text if response.text else "_Report generation concluded._"

    print("\n" + "=" * 70)
    print("📝 GENERATED REPORT PREVIEW")
    print("=" * 70)
    print(final_output)

    with open("security_report.md", "w", encoding="utf-8") as f:
        f.write(final_output)


if __name__ == "__main__":
    gemini_api_key = os.environ.get("GEMINI_API_KEY")
    if not gemini_api_key:
        print("❌ Error: GEMINI_API_KEY environment variable is not set.", file=sys.stderr)
        sys.exit(1)
    run_agent(gemini_api_key)
