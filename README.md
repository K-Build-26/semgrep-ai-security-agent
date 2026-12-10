# 🛡️ AI Security Agent with Semgrep & Gemini

An autonomous Application Security Agent built with **Semgrep**, **Google Gemini**, and **GitHub Actions**, featuring a modern **Next.js** web dashboard. It scans codebases for vulnerabilities, validates source-to-sink context to filter out false alarms, delivers an actionable remediation report with execution traces, timing benchmarks, and token usage metrics.

## 🔄 How It Works:

1. **Application Preloading**: The Python engine runs Semgrep and extracts the repository file tree upfront, injecting prioritized findings directly into the initial model prompt. This eliminates prompt round-trips and reduces token overhead.
2. **Context Compaction & Source-to-Sink Investigation**: Using line-number clues from Semgrep, the agent dynamically inspects compact code slices (`read_code_slice`) around suspicious sinks (dangerous functions) to trace untrusted inputs and verify sanitization without loading entire files.
3. **Execution Traces**: Every tool call, target line range, and observation is recorded step-by-step in the report.
4. **Resilient Fallback Engine**: If rate limits (HTTP 429) or high traffic occur, the agent automatically fails over across a 5-model chain:
5. **Performance & Token Metrics**: Report logs the exact model used, total execution duration (preload vs. LLM analysis time), and token metrics (prompt, response, and total tokens).
6. **Automated Report Delivery**: Reports are published directly to **GitHub Step Summaries**, **Pull Request Comments**, and the **Next.js Web Dashboard**.

---

## 💻 Option 1: Run the Next.js Web Dashboard

The web application allows anyone to enter a public GitHub repository URL, trigger an automated GitHub Actions security scan, and view the formatted Markdown report with interactive severity badges, execution metrics, and one-click code copy buttons.

### 1. Set Up Environment
```bash
cd frontend
cp .env.example .env.local
```

Add your GitHub credentials to `frontend/.env.local`:
```env
GITHUB_OWNER="your-github-username"
GITHUB_REPO="your-security-agent-repo"
GITHUB_PAT="ghp_your_github_personal_access_token"
```

### 2. Install & Start Development Server
```bash
npm install
npm run dev
```
Open `http://localhost:3000` in your browser.

---

## 🖥️ Option 2: Run CLI / Locally

### Prerequisites
- Python 3.10+
- A [Google AI Studio Gemini API Key](https://aistudio.google.com/)

### 1. Clone & Set Up Environment
```bash
git clone https://github.com/<YOUR_USERNAME>/<YOUR_REPO_NAME>.git
cd <YOUR_REPO_NAME>

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
export GEMINI_API_KEY="your-gemini-api-key"
```
### 2. Scan Options
```bash
# Scan current repository
python security_agent.py

# Scan any local directory path
python security_agent.py --target /path/to/project

# Scan ANY remote GitHub repository (clones into an isolated sandbox)
python security_agent.py --repo https://github.com/adeyosemanputra/pygoat
```
The audit report will be saved to `security_report.md

## ⚙️ Option 3: GitHub Actions Automation"
This repository includes two automated workflows:
1. **Internal CI/CD (`security-agent.yml`)**: Automatically scans this repository on every `push` and `pull_request`, posting findings directly as a PR comment.
2. **On-Demand External Scanner (`scan-external-repo.yml`)**: Allows manual scans of any GitHub repository via `workflow_dispatch` in the GitHub Actions tab.

### Setup GitHub Secrets:
1. Go to **Settings** > **Secrets and variables** > **Actions** > **New repository secret**.
2. **Name:** `GEMINI_API_KEY`
3. **Value:** Paste your Gemini API key.
---

## 📂 Repository Structure

```text
├── .github/workflows/
│   ├── scan-external-repo.yml  # On-demand scanner for any GitHub repo URL
│   └── security-agent.yml      # CI/CD scanner for PRs and pushes
├── frontend/                   # Next.js Web Application
│   ├── src/app/
│   │   ├── api/scan/route.ts   # Dispatches GitHub Action workflow
│   │   ├── api/status/route.ts # Polls and downloads artifact report
│   │   └── page.tsx            # Styled dark-mode dashboard UI
│   ├── package.json
│   └── tailwind.config.ts
├── tests/
│   └── fixtures/
│       └── vulnerable_app.py   # Intentional vulnerable test code
├── security_agent.py           # Core agent loop with preloading & compaction
├── requirements.txt            # Python dependencies
├── .semgrepignore              # Excludes tests and virtualenvs from Semgrep
├── .gitignore                  # Excludes sensitive keys and build artifacts
└── README.md                   # Project documentation
```
