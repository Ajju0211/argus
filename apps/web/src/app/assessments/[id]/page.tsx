"use client";

import { use, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  ArrowLeft,
  CheckCircle2,
  Download,
  FileText,
  AlertOctagon,
  AlertTriangle,
  RefreshCw,
  Sparkles,
} from "lucide-react";
import { useAssessmentStream } from "@/lib/useAssessmentStream";
import { BifrostHUD } from "@/components/navigation/BifrostHUD";
import { DeleteAssessmentDialog } from "@/components/assessments/DeleteAssessmentDialog";
import { LiveAgentPanel } from "@/components/live/LiveAgentPanel";
import LiveRunPanes, { computeVerifiedFindingsFromEvents } from "@/components/live/LiveRunPanes";
import { TopologyGrid } from "@/components/live/TopologyGrid";
import { FindingsBoard } from "@/components/live/FindingsBoard";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  cancelAssessment,
  deleteAssessment,
  pauseAssessment,
  resumeAssessment,
  startAssessment,
} from "@/lib/api";

interface PageProps {
  params: Promise<{ id: string }>;
}

export default function AssessmentLivePage({ params }: PageProps) {
  const resolvedParams = use(params);
  const assessmentId = resolvedParams.id;
  const router = useRouter();
  const { assessment, events, connectionStatus, isReplaying, replayCount, refresh, reconnect } =
    useAssessmentStream(assessmentId);
  const [isActionLoading, setIsActionLoading] = useState(false);
  const [isDeleteDialogOpen, setIsDeleteDialogOpen] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const liveVerifiedCount = useMemo(
    () => computeVerifiedFindingsFromEvents(events),
    [events]
  );

  const handlePause = async () => {
    setIsActionLoading(true);
    try {
      await pauseAssessment(assessmentId);
      await refresh();
      setTimeout(() => void refresh(), 600);
    } catch (err) {
      console.error("Failed to pause:", err);
    } finally {
      setIsActionLoading(false);
    }
  };

  const handleStart = async () => {
    setIsActionLoading(true);
    try {
      await startAssessment(assessmentId);
      await refresh();
      reconnect();
      setTimeout(() => void refresh(), 600);
    } catch (err) {
      console.error("Failed to start:", err);
    } finally {
      setIsActionLoading(false);
    }
  };

  const handleResume = async () => {
    setIsActionLoading(true);
    try {
      await resumeAssessment(assessmentId);
      await refresh();
      reconnect();
      setTimeout(() => void refresh(), 600);
    } catch (err) {
      console.error("Failed to resume:", err);
    } finally {
      setIsActionLoading(false);
    }
  };

  const handleCancel = async () => {
    setIsActionLoading(true);
    try {
      await cancelAssessment(assessmentId);
      await refresh();
      setTimeout(() => void refresh(), 600);
    } catch (err) {
      console.error("Failed to cancel:", err);
    } finally {
      setIsActionLoading(false);
    }
  };

  const handleDelete = async () => {
    setIsDeleting(true);
    setDeleteError(null);
    try {
      await deleteAssessment(assessmentId);
      setIsDeleteDialogOpen(false);
      router.push("/");
      router.refresh();
    } catch (err: any) {
      setDeleteError(err?.message || "Failed to delete assessment.");
    } finally {
      setIsDeleting(false);
    }
  };

  const closeDeleteDialog = () => {
    if (isDeleting) return;
    setIsDeleteDialogOpen(false);
    setDeleteError(null);
  };

  const handleDownloadPdf = () => {
    window.open(`/api/v1/assessments/${assessmentId}/report/pdf`, "_blank");
  };

  if (!assessment) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[60vh] space-y-3">
        <div className="h-6 w-6 animate-spin rounded-full border-2 border-primary border-t-transparent"></div>
        <p className="text-xs text-muted-foreground">Connecting to Assessment Stream...</p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Breadcrumb Nav */}
      <div className="flex items-center justify-between text-xs">
        <div className="flex items-center gap-2 text-muted-foreground">
          <Link href="/" className="hover:text-foreground flex items-center gap-1 transition-colors">
            <ArrowLeft className="h-3 w-3" />
            Command Center
          </Link>
          <span>/</span>
          <span className="text-foreground font-medium">{assessment.name || assessment.id}</span>
        </div>

        <div className="flex items-center gap-3">
          {assessment.langfuse_trace_id && (
            <a
              href={
                assessment.langfuse_url ||
                `https://us.cloud.langfuse.com/project/traces/${assessment.langfuse_trace_id}`
              }
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-primary hover:text-primary/80 transition-colors font-medium text-xs font-mono"
              title="Open trace in Langfuse Cloud"
            >
              <span>Langfuse Trace ↗</span>
            </a>
          )}
          <Link
            href={`/assessments/${assessmentId}/evidence`}
            className="text-muted-foreground hover:text-foreground transition-colors font-medium text-xs"
          >
            Evidence Vault →
          </Link>
          <Link
            href={`/assessments/${assessmentId}/report`}
            className="text-muted-foreground hover:text-foreground transition-colors font-medium text-xs"
          >
            Executive Report →
          </Link>
        </div>
      </div>

      {/* Assessment Header & Status Controls */}
      <BifrostHUD
        assessment={assessment}
        onStart={handleStart}
        onPause={handlePause}
        onResume={handleResume}
        onCancel={handleCancel}
        onDelete={() => {
          setDeleteError(null);
          setIsDeleteDialogOpen(true);
        }}
        onDownloadPdf={handleDownloadPdf}
        isActionLoading={isActionLoading}
        liveVerifiedCount={liveVerifiedCount}
      />

      {/* Durable background execution notice */}
      {(assessment.status === "RUNNING" || assessment.status === "QUEUED") && (
        <div className="rounded-lg border border-primary/30 bg-primary/5 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs animate-in fade-in">
          <div className="flex items-center gap-2 font-medium text-foreground">
            <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
            {assessment.status === "QUEUED"
              ? `Queued${assessment.queue_position ? ` (#${assessment.queue_position})` : ""} — a background worker will start this run automatically.`
              : "Running in the background — you can leave this page or close the browser; execution continues."}
          </div>
          <span className="font-mono text-[10px] text-muted-foreground">
            {assessment.attempts && assessment.attempts > 1
              ? `attempt ${assessment.attempts}${assessment.resume_from_node ? ` · resumed at ${assessment.resume_from_node}` : ""}`
              : "durable SQLite queue"}
          </span>
        </div>
      )}

      {/* Replay / catch-up notice when attaching to an in-flight run */}
      {isReplaying && (
        <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 flex items-center justify-between gap-2 text-xs animate-in fade-in">
          <div className="flex items-center gap-2 font-medium text-sky-400">
            <RefreshCw className="h-3.5 w-3.5 animate-spin" />
            Catching up — replaying {replayCount} persisted event{replayCount === 1 ? "" : "s"} from this run.
          </div>
          <span className="font-mono text-[10px] text-muted-foreground">
            {connectionStatus}
          </span>
        </div>
      )}

      {/* Prominent Simulated Execution Mode Banner (Item 3) */}
      {assessment.simulation && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3.5 flex items-center justify-between gap-3 text-amber-500 animate-in fade-in">
          <div className="flex items-center gap-2.5 font-mono text-xs font-semibold">
            <span className="h-2.5 w-2.5 rounded-full bg-amber-500 animate-pulse" />
            SIMULATED RUN - NOT LIVE TESTING
          </div>
          <Badge variant="outline" className="font-mono text-[10px] border-amber-500/40 text-amber-500 bg-amber-500/10">
            Simulated Tool Outputs & Mock Gateway
          </Badge>
        </div>
      )}

      {/* Spec 13: Prominent Completion & PDF Deliverable Banner (Success State) */}
      {assessment.is_terminal && assessment.status !== "FAILED" && assessment.outcome !== "FAILED" && (
        <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/30 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 animate-in fade-in">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-md bg-emerald-500/20 text-emerald-500">
              <CheckCircle2 className="h-5 w-5" />
            </div>
            <div>
              <div className="font-semibold text-sm text-foreground flex items-center gap-2">
                Autonomous Assessment Complete
                <Badge variant="outline" className="font-mono text-[10px] bg-emerald-500/10 text-emerald-500 border-emerald-500/30">
                  Deliverable Ready
                </Badge>
              </div>
              <div className="text-xs text-muted-foreground mt-0.5">
                Client-ready, evidence-backed penetration testing report compiled with cryptographic verification.
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2.5 shrink-0">
            <Button asChild variant="outline" size="sm" className="font-mono text-xs">
              <a href={`/api/v1/assessments/${assessmentId}/report?format=md`} download>
                Markdown (.md)
              </a>
            </Button>
            <Button
              onClick={handleDownloadPdf}
              size="sm"
              className="bg-emerald-600 hover:bg-emerald-700 text-white gap-1.5 font-medium text-xs shadow-sm"
            >
              <Download className="h-3.5 w-3.5" />
              Download Client PDF Report
            </Button>
          </div>
        </div>
      )}

      {/* Failure Diagnostic & Troubleshooting Card (Failure State) */}
      {assessment.is_terminal && (assessment.status === "FAILED" || assessment.outcome === "FAILED" || Boolean(assessment.error)) && (() => {
        const failureMessage =
          assessment.failure_message ||
          assessment.error ||
          assessment.summary ||
          "Assessment halted under fail-closed safety policy.";
        const failureCode = assessment.failure_code || "UNKNOWN";
        const isResumable = [
          "LLM_QUOTA_EXHAUSTED",
          "LLM_UNREACHABLE",
          "TOOL_TIMEOUT",
          "UNKNOWN",
        ].includes(failureCode);
        const steps =
          assessment.recommended_steps && assessment.recommended_steps.length > 0
            ? assessment.recommended_steps
            : [
                "Review the diagnostic error trace for failure details.",
                "Resume the assessment when ready if the error was transient.",
              ];

        return (
          <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-5 space-y-4 animate-in fade-in">
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
              <div className="flex items-start gap-3">
                <div className="p-2 rounded-md bg-rose-500/20 text-rose-500 shrink-0 mt-0.5">
                  <AlertOctagon className="h-5 w-5" />
                </div>
                <div className="space-y-1">
                  <div className="font-semibold text-sm text-foreground flex flex-wrap items-center gap-2">
                    Assessment Halted: Fail-Closed Protection Enforced
                    <Badge variant="outline" className="font-mono text-[10px] bg-rose-500/10 text-rose-400 border-rose-500/30">
                      STATUS: FAILED
                    </Badge>
                    {failureCode && (
                      <Badge variant="outline" className="font-mono text-[10px] bg-amber-500/10 text-amber-400 border-amber-500/30">
                        {failureCode}
                      </Badge>
                    )}
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Argus stopped safely without violating boundaries or hallucinating findings.
                  </p>
                </div>
              </div>

              {isResumable && (
                <div className="flex items-center gap-2 shrink-0">
                  <Button
                    size="sm"
                    onClick={handleResume}
                    disabled={isActionLoading}
                    className="bg-emerald-600 hover:bg-emerald-700 text-white font-medium text-xs gap-1.5 shadow-sm"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${isActionLoading ? "animate-spin" : ""}`} />
                    Resume Assessment
                  </Button>
                </div>
              )}
            </div>

            {/* Error Message Callout */}
            <div className="rounded-md bg-background/70 border border-rose-500/20 p-3 font-mono text-xs text-rose-300">
              <div className="text-[10px] uppercase tracking-wider text-rose-400/80 mb-1 font-sans font-semibold">
                Diagnostic Trace & Stop Reason:
              </div>
              {failureMessage}
            </div>

            {/* Root Cause & Remediation Guide */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs pt-1">
              <div className="rounded-md border border-border/60 bg-card/60 p-3 space-y-1.5">
                <div className="font-semibold text-foreground flex items-center gap-1.5">
                  <AlertTriangle className="h-3.5 w-3.5 text-amber-500 shrink-0" />
                  Failure Analysis:
                </div>
                <p className="text-muted-foreground text-[11px] leading-relaxed">
                  {failureCode === "LLM_QUOTA_EXHAUSTED"
                    ? "Upstream model rate limits or token quotas were reached. Live execution paused cleanly to prevent runaway spend or partial inferences."
                    : failureCode === "LLM_AUTH_INVALID"
                    ? "Upstream model API key was invalid or missing permissions. Execution halted to prevent unauthorized access."
                    : failureCode === "LLM_UNREACHABLE"
                    ? "Bifrost AI Gateway or configured LLM endpoint was unreachable or timed out. In live mode, Argus halts safely rather than fabricating actions."
                    : failureCode === "POLICY_DENIED"
                    ? "The agent proposed an action outside authorized bounds. SEC-01 fail-closed protection immediately halted execution."
                    : failureCode === "TOOL_TIMEOUT"
                    ? "A security tool exceeded the allowed per-action timeout limit without returning data."
                    : failureCode === "TOOL_NOT_FOUND"
                    ? "A required CLI tool was not found in the PATH of the host environment executing the assessment."
                    : "The assessment encountered an unrecoverable exception and halted safely under fail-closed security rules."}
                </p>
              </div>

              <div className="rounded-md border border-border/60 bg-card/60 p-3 space-y-1.5">
                <div className="font-semibold text-foreground flex items-center gap-1.5">
                  <RefreshCw className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
                  Recommended Next Steps:
                </div>
                <ol className="text-muted-foreground text-[11px] leading-relaxed list-decimal pl-4 space-y-1">
                  {steps.map((step, idx) => (
                    <li key={idx}>{step}</li>
                  ))}
                </ol>
              </div>
            </div>
          </div>
        );
      })()}

      <LiveAgentPanel
        assessment={assessment}
        events={events}
        connectionStatus={connectionStatus}
      />

      {/* Main Dual-Pane Live Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left: Terminal + Agent Event Feed (raw tool output + decision cards) */}
        <div className="xl:col-span-7">
          <LiveRunPanes
            events={events}
            connectionStatus={connectionStatus}
            isTerminal={assessment.is_terminal}
            assessmentStatus={assessment.status}
            isReplaying={isReplaying}
            replayCount={replayCount}
          />
        </div>

        {/* Right: Topology & Findings */}
        <div className="xl:col-span-5 space-y-5">
          <TopologyGrid assessment={assessment} />
          <FindingsBoard
            findings={assessment.findings || []}
            assessmentId={assessmentId}
          />
        </div>
      </div>

      <DeleteAssessmentDialog
        open={isDeleteDialogOpen}
        assessment={assessment}
        isDeleting={isDeleting}
        error={deleteError}
        onClose={closeDeleteDialog}
        onConfirm={handleDelete}
      />
    </div>
  );
}
