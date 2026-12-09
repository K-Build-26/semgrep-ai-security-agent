import { NextResponse } from "next/server";
import AdmZip from "adm-zip";

export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const runId = searchParams.get("runId");

  if (!runId) {
    return NextResponse.json({ error: "runId is required" }, { status: 400 });
  }

  const owner = process.env.GITHUB_OWNER;
  const repo = process.env.GITHUB_REPO;
  const token = process.env.GITHUB_PAT;

  try {
    const runRes = await fetch(
      `https://api.github.com/repos/${owner}/${repo}/actions/runs/${runId}`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/vnd.github+json",
        },
      }
    );

    const runData = await runRes.json();
    const status = runData.status;
    const conclusion = runData.conclusion;

    if (status !== "completed") {
      return NextResponse.json({ status: "in_progress", runStatus: status });
    }

    const artifactsRes = await fetch(
      `https://api.github.com/repos/${owner}/${repo}/actions/runs/${runId}/artifacts`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/vnd.github+json",
        },
      }
    );

    const artifactsData = await artifactsRes.json();
    const reportArtifact = artifactsData.artifacts?.find((a: any) => a.name === "security-report");

    if (!reportArtifact) {
      return NextResponse.json({
        status: "completed",
        conclusion,
        report: "# ⚠️ Scan Finished\n\nNo report artifact was found or the scan encountered an unhandled error.",
      });
    }

    const zipRes = await fetch(reportArtifact.archive_download_url, {
      headers: {
        Authorization: `Bearer ${token}`,
      },
    });

    const arrayBuffer = await zipRes.arrayBuffer();
    const buffer = Buffer.from(arrayBuffer);

    const zip = new AdmZip(buffer);
    const zipEntries = zip.getEntries();
    const mdEntry = zipEntries.find((entry) => entry.entryName === "security_report.md");

    const reportContent = mdEntry ? mdEntry.getData().toString("utf8") : "# Error reading report file.";

    return NextResponse.json({
      status: "completed",
      conclusion,
      report: reportContent,
    });
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}
