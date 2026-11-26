"use client";

import { useState } from "react";
import Link from "next/link";
import {
  Shield,
  Layers,
  Pause,
  Play,
  Square,
  FileText,
  Check,
  Copy,
  Trash2,
  ExternalLink,
  Globe,
  Server,
  Terminal,
  Activity,
  Lock,
  Sparkles,
  RefreshCw,
  Cpu,
} from "lucide-react";
import { AssessmentDetail } from "@/lib/types";
import { getStatusColor } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

interface BifrostHUDProps {
  assessment: AssessmentDetail;
  onStart?: () => void;
  onPause?: () => void;
  onResume?: () => void;
  onCancel?: () => void;
  onDelete?: () => void;
  onDownloadPdf?: () => void;
  isActionLoading?: boolean;
  liveVerifiedCount?: number;
}

export function BifrostHUD({
  assessment,
  onStart,
  onPause,
  onResume,
  onCancel,
  onDelete,
  onDownloadPdf,
  isActionLoading = false,
  liveVerifiedCount,
}: BifrostHUDProps) {
  const statusInfo = getStatusColor(assessment.status);
  const [copiedField, setCopiedField] = useState<"target" | "trace" | "id" | null>(null);

  const targetValue = assessment.target?.value || "Target Unset";
  const assetsCount = assessment.discovered_assets?.length || 0;
  const servicesCount = assessment.discovered_services?.length || 0;
  const findings = assessment.findings || [];
  const findingsCount = liveVerifiedCount ?? findings.length;
  const evidenceCount = assessment.evidence_refs?.length || 0;

  // Findings severity breakdown
  const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = findings.filter((f) => f.severity === "HIGH").length;
  const mediumCount = findings.filter((f) => f.severity === "MEDIUM").length;

  const handleCopy = (text: string, field: "target" | "trace" | "id") => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(text);
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 2000);
    }
  };

  const isNetwork = targetValue.includes("/") && !targetValue.startsWith("http");
  const isHttps = targetValue.startsWith("https://");

  const langfuseUrl =
    assessment.langfuse_url ||
    (assessment.langfuse_trace_id
      ? `https://us.cloud.langfuse.com/project/traces/${assessment.langfuse_trace_id}`
      : null);

  return (
    <div className="rounded-xl border border-border/80 bg-card shadow-sm overflow-hidden transition-all duration-200">
      {/* Top Banner: Target Identity & Primary Action Console */}
      <div className="p-4 sm:p-5 border-b border-border/60 bg-muted/10">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          {/* Target Identity & Execution State */}
          <div className="flex flex-wrap items-center gap-3">
            {/* Status Indicator */}
            <div
              className={`inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-mono font-medium border ${statusInfo.badge} shadow-2xs`}
            >
              <span className="relative flex h-2 w-2">
                {assessment.status === "RUNNING" && (
                  <span
                    className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${statusInfo.dot}`}
                  />
                )}
                <span className={`relative inline-flex rounded-full h-2 w-2 ${statusInfo.dot}`} />
              </span>
              <span className="tracking-wide uppercase text-[11px] font-semibold">
                {assessment.status}
              </span>
            </div>

            {/* Target Address Card with Protocol Badge */}
            <div className="flex items-center gap-2 bg-background/80 border border-border/70 rounded-lg px-3 py-1.5 shadow-2xs">
              <span className="text-muted-foreground flex items-center gap-1.5 text-xs font-mono">
                {isNetwork ? (
                  <Server className="h-3.5 w-3.5 text-sky-400" />
                ) : (
                  <Globe className={`h-3.5 w-3.5 ${isHttps ? "text-emerald-400" : "text-amber-400"}`} />
                )}
              </span>
              <span className="font-mono text-xs sm:text-sm font-semibold text-foreground tracking-tight select-all">
                {targetValue}
              </span>
              <button
                type="button"
                onClick={() => handleCopy(targetValue, "target")}
                className="text-muted-foreground hover:text-foreground transition-colors p-1 rounded hover:bg-muted"
                title="Copy Target Address"
                aria-label="Copy Target Address"
              >
                {copiedField === "target" ? (
                  <Check className="h-3 w-3 text-emerald-500" />
                ) : (
                  <Copy className="h-3 w-3 opacity-60 hover:opacity-100" />
                )}
              </button>
            </div>

            {/* Assessment ID Chip */}
            <div className="hidden sm:flex items-center gap-1.5 text-[11px] font-mono text-muted-foreground bg-muted/40 border border-border/50 rounded-md px-2.5 py-1">
              <span>id:</span>
              <span className="text-foreground/90 font-medium">{assessment.id}</span>
              <button
                type="button"
                onClick={() => handleCopy(assessment.id, "id")}
                className="hover:text-foreground p-0.5"
                title="Copy ID"
              >
                {copiedField === "id" ? (
                  <Check className="h-2.5 w-2.5 text-emerald-500" />
                ) : (
                  <Copy className="h-2.5 w-2.5 opacity-50 hover:opacity-100" />
                )}
              </button>
            </div>

            {/* Mode Badge */}
            {assessment.simulation ? (
              <Badge
                variant="outline"
                className="text-[10px] font-mono font-medium bg-amber-500/10 text-amber-500 border-amber-500/30 px-2.5 py-0.5 rounded-full"
              >
                <Sparkles className="h-3 w-3 mr-1" />
                Simulated Run
              </Badge>
            ) : (
              <Badge
                variant="outline"
                className="text-[10px] font-mono font-medium bg-emerald-500/10 text-emerald-500 border-emerald-500/30 px-2.5 py-0.5 rounded-full"
              >
                <Lock className="h-2.5 w-2.5 mr-1" />
                Live Pentest
              </Badge>
            )}
          </div>

          {/* Action Console: Operations, Reporting, & Lifecycle Controls */}
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {/* Start Button */}
            {assessment.status === "READY" && (
              <Button
                variant="default"
                size="sm"
                onClick={onStart}
                disabled={isActionLoading}
                className="gap-1.5 text-xs h-8 px-3.5 bg-emerald-600 hover:bg-emerald-700 text-white font-medium shadow-xs"
              >
                <Play className="h-3.5 w-3.5 fill-current" />
                <span>Start Assessment</span>
              </Button>
            )}

            {/* Pause Button */}
            {assessment.status === "RUNNING" && assessment.is_live !== false && (
              <Button
                variant="outline"
                size="sm"
                onClick={onPause}
                disabled={isActionLoading}
                className="gap-1.5 text-xs h-8 px-3 border-border hover:bg-muted text-foreground"
              >
                <Pause className="h-3.5 w-3.5" />
                <span>Pause</span>
              </Button>
            )}

            {/* Resume Button */}
            {(assessment.status === "PAUSED" ||
              assessment.status === "FAILED" ||
              (assessment.status === "RUNNING" && assessment.is_live === false)) && (
              <Button
                variant="default"
                size="sm"
                onClick={onResume}
                disabled={isActionLoading}
                className="gap-1.5 text-xs h-8 px-3.5 bg-emerald-600 hover:bg-emerald-700 text-white font-medium shadow-xs"
              >
                <Play className="h-3.5 w-3.5 fill-current" />
                <span>Resume</span>
              </Button>
            )}

            {/* Abort Button */}
            {!assessment.is_terminal &&
              ["RUNNING", "PAUSED", "QUEUED", "READY"].includes(assessment.status) && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={onCancel}
                  disabled={isActionLoading}
                  className="gap-1.5 text-xs h-8 px-3 text-rose-500 border-rose-500/30 hover:bg-rose-500/10 hover:text-rose-400"
                >
                  <Square className="h-3 w-3 fill-current" />
                  <span>Abort</span>
                </Button>
              )}

            {/* PDF Report Deliverable */}
            <Button
              variant="outline"
              size="sm"
              onClick={onDownloadPdf}
              className="gap-1.5 text-xs h-8 px-3 border-border/80 hover:bg-muted"
            >
              <FileText className="h-3.5 w-3.5 text-muted-foreground" />
              <span>PDF Report</span>
            </Button>

            {/* Evidence Vault Quick Link */}
            <Button
              asChild
              variant="outline"
              size="sm"
              className="gap-1.5 text-xs h-8 px-3 border-border/80 hover:bg-muted font-mono"
            >
              <Link href={`/assessments/${assessment.id}/evidence`}>
                <Shield className="h-3.5 w-3.5 text-emerald-500" />
                <span>Vault ({evidenceCount})</span>
              </Link>
            </Button>

            {/* Delete Button */}
            {onDelete && (
              <Button
                variant="ghost"
                size="sm"
                onClick={onDelete}
                disabled={isActionLoading}
                className="h-8 w-8 p-0 text-muted-foreground hover:text-rose-500 hover:bg-rose-500/10"
                title="Delete Assessment"
                aria-label="Delete Assessment"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            )}
          </div>
        </div>
      </div>

      {/* Bottom Ribbon: Operational Telemetry Gauges & Intelligence Health */}
      <div className="grid grid-cols-2 md:grid-cols-4 divide-x divide-y md:divide-y-0 divide-border/60 bg-card text-xs">
        {/* Metric 1: Attack Surface Scope */}
        <div className="p-3.5 sm:px-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="p-2 rounded-lg bg-sky-500/10 text-sky-500 shrink-0">
              <Globe className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-[11px] text-muted-foreground font-medium">Attack Surface</div>
              <div className="font-semibold text-foreground text-sm font-mono mt-0.5">
                {assetsCount} <span className="text-[11px] text-muted-foreground font-sans font-normal">host{assetsCount === 1 ? "" : "s"}</span>
              </div>
            </div>
          </div>
          <Badge variant="outline" className="font-mono text-[10px] text-muted-foreground border-border/60 shrink-0">
            {servicesCount} service{servicesCount === 1 ? "" : "s"}
          </Badge>
        </div>

        {/* Metric 2: Verified Vulnerabilities */}
        <div className="p-3.5 sm:px-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className={`p-2 rounded-lg shrink-0 ${findingsCount > 0 ? "bg-rose-500/10 text-rose-500" : "bg-muted text-muted-foreground"}`}>
              <Shield className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-[11px] text-muted-foreground font-medium">Security Findings</div>
              <div className="font-semibold text-foreground text-sm font-mono mt-0.5 flex items-center gap-1.5">
                <span>{findingsCount}</span>
                {findingsCount > 0 ? (
                  <span className="text-[10px] text-emerald-500 font-sans font-medium">Verified</span>
                ) : (
                  <span className="text-[11px] text-muted-foreground font-sans font-normal">Clean</span>
                )}
              </div>
            </div>
          </div>
          {findingsCount > 0 ? (
            <div className="flex items-center gap-1 shrink-0 font-mono text-[10px]">
              {criticalCount > 0 && (
                <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-400 font-semibold">
                  {criticalCount}C
                </span>
              )}
              {highCount > 0 && (
                <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-400 font-semibold">
                  {highCount}H
                </span>
              )}
              {mediumCount > 0 && (
                <span className="px-1.5 py-0.5 rounded bg-blue-500/20 text-blue-400 font-semibold">
                  {mediumCount}M
                </span>
              )}
            </div>
          ) : (
            <span className="text-[10px] font-mono text-muted-foreground/60 shrink-0">0 CVE</span>
          )}
        </div>

        {/* Metric 3: Cryptographic Evidence Vault */}
        <div className="p-3.5 sm:px-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-500 shrink-0">
              <Lock className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-[11px] text-muted-foreground font-medium">Cryptographic Vault</div>
              <div className="font-semibold text-foreground text-sm font-mono mt-0.5">
                {evidenceCount} <span className="text-[11px] text-muted-foreground font-sans font-normal">artifacts</span>
              </div>
            </div>
          </div>
          <Badge variant="outline" className="font-mono text-[10px] text-emerald-500 border-emerald-500/30 bg-emerald-500/5 shrink-0">
            SHA-256 Attested
          </Badge>
        </div>

        {/* Metric 4: AI Telemetry & Langfuse Integration */}
        <div className="p-3.5 sm:px-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="p-2 rounded-lg bg-indigo-500/10 text-indigo-400 shrink-0">
              <Cpu className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-[11px] text-muted-foreground font-medium">Intelligence Gateway</div>
              <div className="font-semibold text-foreground text-xs font-mono mt-0.5 truncate">
                {assessment.langfuse_trace_id ? (
                  <span className="text-emerald-400">Trace Active</span>
                ) : (
                  <span className="text-muted-foreground">Bifrost Connected</span>
                )}
              </div>
            </div>
          </div>
          {assessment.langfuse_trace_id && langfuseUrl ? (
            <a
              href={langfuseUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-[11px] font-mono text-primary hover:text-primary/80 transition-colors shrink-0"
              title="Open trace in Langfuse Cloud"
            >
              <span>Trace</span>
              <ExternalLink className="h-2.5 w-2.5" />
            </a>
          ) : (
            <span className="text-[10px] font-mono text-muted-foreground shrink-0">
              {assessment.budget?.iterations_used ?? 0} iter
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
