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
    Runs Semgrep rules (auto / owasp / p/security-audit) and returns JSON results.
    """
    print(f"\n[TOOL TRACE] 🛠️ Executing Semgrep scan on '{target_dir}'...")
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
        
        # Simplify output to save context window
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
        print(f"[TOOL TRACE] ✅ Semgrep returned {len(findings)} findings.")
        return json.dumps(findings, indent=2)
    except Exception as e:
        return f"Error running semgrep: {str(e)}"

def read_file(path: str, start_line: int = 1, end_line: int = 100) -> str:
    """
    Reads source code from a file with line numbers for context verification.
    """
    print(f"\n[TOOL TRACE] 🛠️ Reading file '{path}' (lines {start_line}-{end_line})...")
    if not os.path.exists(path):
        return f"File '{path}' not found."
    
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        
        selected = lines[max(0, start_line - 1): min(len(lines), end_line)]
        numbered = [f"{start_line + i}: {line}" for i, line in enumerate(selected)]
        return "".join(numbered)
    except Exception as e:
        return f"Error reading file {path}: {str(e)}"

def list_files(directory: str = ".") -> str:
    """
    Lists files in the project to understand repository layout.
    """
    print(f"\n[TOOL TRACE] 🛠️ Listing files in '{directory}'...")
    file_list = []
    for root, dirs, files in os.walk(directory):
        # Ignore git and venv folders
        if ".git" in root or "venv" in root or "__pycache__" in root:
            continue
        for file in files:
            file_list.append(os.path.relpath(os.path.join(root, file), directory))
    return "\n".join(file_list[:100])

# Tool dictionary mapping
TOOLS = {
    "run_semgrep_scan": run_semgrep_scan,
    "read_file": read_file,
    "list_files": list_files
}

# ---------------------------------------------------------------------------
# 2. Agent Loop Implementation
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are an automated AppSec Senior Security Engineer Agent.
Your job is to:
1. Scan the repository for vulnerabilities using `run_semgrep_scan`.
2. Inspect the relevant source code files with `read_file` to confirm if findings are true positives.
3. Validate if user inputs reach dangerous sinks or if proper sanitization exists.
4. Output a comprehensive final Markdown Security Report containing:
   - Summary of scanned files and verified vulnerabilities.
   - For each verified issue: Severity, File path, Line number, Root Cause analysis, and secure Code Fix snippet.
   - Any false positives dismissed and the justification.
"""

def run_agent(api_key: str, max_iterations: int = 10):
    client = genai.Client(api_key=api_key)
    
    # Define tool declarations for Gemini
    tools_config = [run_semgrep_scan, read_file, list_files]
    
    # Initialize multi-turn chat session with tools
    chat = client.chats.create(
        model="gemini-3.5-flash-lite",
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            temperature=0.2,
            tools=tools_config,
        )
    )

    prompt = "Review this project for security issues. Discover vulnerabilities, inspect context, and provide the final security review report."
    print("=" * 60)
    print("🤖 Agent Task Started: 'Review this project for security issues'")
    print("=" * 60)

    response = chat.send_message(prompt)

    iteration = 0
    traces = []

    while iteration < max_iterations:
        iteration += 1
        print(f"\n--- [Iteration {iteration}] ---")
        
        # Check if the model requested function calls
        function_calls = response.function_calls
        if not function_calls:
            print("\n[AGENT] No more tool calls needed. Final report generated.")
            break

        # Execute all requested tool calls
        function_responses = []
        for call in function_calls:
            fn_name = call.name
            fn_args = call.args or {}
            
            trace_entry = f"Step {iteration}: Called `{fn_name}` with args `{dict(fn_args)}`"
            traces.append(trace_entry)
            print(f"[REASONING TRACE] 🧠 LLM decided to execute: {fn_name}({dict(fn_args)})")
            
            # Execute Python function
            tool_fn = TOOLS.get(fn_name)
            if tool_fn:
                tool_output = tool_fn(**fn_args)
            else:
                tool_output = f"Error: Tool {fn_name} does not exist."
            
            function_responses.append(
                types.Part.from_function_response(
                    name=fn_name,
                    response={"result": tool_output}
                )
            )

        # Feed tool execution results back to Gemini
        response = chat.send_message(function_responses)

    # Save traces and final report
    final_output = f"## 🔍 Agent Reasoning & Tool Traces\n\n"
    for t in traces:
        final_output += f"- {t}\n"
    final_output += f"\n---\n\n## 🛡️ Security Audit Report\n\n"
    final_output += response.text

    print("\n" + "=" * 60)
    print("📋 FINAL GENERATED REPORT")
    print("=" * 60)
    print(final_output)

    with open("security_report.md", "w") as f:
        f.write(final_output)

if __name__ == "__main__":
    gemini_api_key = os.environ.get("GEMINI_API_KEY")
    if not gemini_api_key:
        print("❌ Error: GEMINI_API_KEY environment variable is not set.", file=sys.stderr)
        sys.exit(1)
    run_agent(gemini_api_key)
