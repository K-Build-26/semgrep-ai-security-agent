import { NextResponse } from "next/server";

export async function POST(req: Request) {
  try {
    const { targetRepo } = await req.json();

    if (!targetRepo) {
      return NextResponse.json({ error: "Repository URL is required" }, { status: 400 });
    }

    const owner = process.env.GITHUB_OWNER;
    const repo = process.env.GITHUB_REPO;
    const token = process.env.GITHUB_PAT;

    const dispatchRes = await fetch(
      `https://api.github.com/repos/${owner}/${repo}/actions/workflows/scan-external-repo.yml/dispatches`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/vnd.github+json",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          ref: "main",
          inputs: {
            target_repo: targetRepo,
          },
        }),
      }
    );

    if (!dispatchRes.ok) {
      const errText = await dispatchRes.text();
      return NextResponse.json({ error: `GitHub Dispatch failed: ${errText}` }, { status: dispatchRes.status });
    }

    await new Promise((resolve) => setTimeout(resolve, 2000));

    const runsRes = await fetch(
      `https://api.github.com/repos/${owner}/${repo}/actions/workflows/scan-external-repo.yml/runs?per_page=1`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/vnd.github+json",
        },
      }
    );

    const runsData = await runsRes.json();
    const runId = runsData.workflow_runs?.[0]?.id;

    return NextResponse.json({ success: true, runId });
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}
