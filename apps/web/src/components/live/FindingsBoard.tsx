"use client";

import { useState } from "react";
import Link from "next/link";
import {
  Bug,
  ShieldCheck,
  ExternalLink,
  ChevronDown,
  ChevronRight,
  Copy,
  Check,
  Terminal,
  AlertTriangle,
  Lock,
  Flame,
} from "lucide-react";
import { Finding } from "@/lib/types";
import { getSeverityColor } from "@/lib/utils";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

interface FindingsBoardProps {
  findings: Finding[];
  assessmentId: string;
}

export function FindingsBoard({ findings, assessmentId }: FindingsBoardProps) {
  const [expandedFindings, setExpandedFindings] = useState<Set<string>>(new Set());
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const toggleExpand = (id: string) => {
    setExpandedFindings((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleCopyRepro = (steps: string, id: string) => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(steps);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 2000);
    }
  };

  const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = findings.filter((f) => f.severity === "HIGH").length;
  const mediumCount = findings.filter((f) => f.severity === "MEDIUM").length;
  const lowCount = findings.filter((f) => f.severity === "LOW" || f.severity === "INFORMATIONAL").length;

  return (
    <Card className="border-border/80 bg-card shadow-sm overflow-hidden">
      <CardHeader className="border-b border-border/60 py-3.5 px-4 sm:px-5 flex flex-row items-center justify-between bg-muted/20">
        <div className="flex items-center gap-2">
          <Bug className="h-4 w-4 text-rose-500" />
          <CardTitle className="text-xs font-semibold tracking-tight text-foreground uppercase">
            Verified Security Findings
          </CardTitle>
        </div>

        <div className="flex items-center gap-1.5 font-mono text-[10px]">
          {criticalCount > 0 && (
            <Badge className="bg-rose-500/20 text-rose-400 border-rose-500/30 px-1.5 py-0 font-semibold">
              {criticalCount} Critical
            </Badge>
          )}
          {highCount > 0 && (
            <Badge className="bg-amber-500/20 text-amber-400 border-amber-500/30 px-1.5 py-0 font-semibold">
              {highCount} High
            </Badge>
          )}
          {mediumCount > 0 && (
            <Badge className="bg-blue-500/20 text-blue-400 border-blue-500/30 px-1.5 py-0 font-semibold">
              {mediumCount} Med
            </Badge>
          )}
          <Badge variant="outline" className="border-border/60 text-muted-foreground px-2 py-0 font-normal">
            {findings.length} Total
          </Badge>
        </div>
      </CardHeader>

      <CardContent className="p-4 sm:p-5 space-y-3">
        {findings.length === 0 ? (
          <div className="rounded-xl border border-dashed border-border/70 bg-muted/10 p-8 text-center space-y-2.5">
            <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-full bg-muted/40 border border-border/60">
              <ShieldCheck className="h-5 w-5 text-emerald-500" />
            </div>
            <div className="space-y-1">
              <p className="text-xs font-medium text-foreground">Zero Verified Vulnerabilities</p>
              <p className="text-[11px] text-muted-foreground max-w-sm mx-auto leading-relaxed">
                ARGUS rejects unverified anomalies. Only observations verified against multi-tier cryptographic proofs are promoted.
              </p>
            </div>
          </div>
        ) : (
          findings.map((finding) => {
            const sev = getSeverityColor(finding.severity);
            const isExpanded = expandedFindings.has(finding.finding_id);

            return (
              <div
                key={finding.finding_id}
                className="rounded-lg border border-border/70 bg-card/80 p-3.5 space-y-3 transition-all duration-150 hover:border-border hover:shadow-2xs"
              >
                {/* Header: Severity, Title, & Verified Tag */}
                <div className="flex items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${sev.badge}`}
                      >
                        {finding.severity}
                      </span>
                      <h4 className="text-xs font-semibold text-foreground tracking-tight break-words">
                        {finding.title}
                      </h4>
                    </div>

                    <p className="text-xs text-muted-foreground leading-relaxed line-clamp-2">
                      {finding.description}
                    </p>
                  </div>

                  <Badge
                    variant="outline"
                    className="gap-1 shrink-0 font-mono text-[10px] border-emerald-500/30 text-emerald-500 bg-emerald-500/5"
                  >
                    <ShieldCheck className="h-3 w-3" />
                    Verified
                  </Badge>
                </div>

                {/* Target Scope Tags */}
                <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-muted-foreground">
                  {finding.affected_asset && (
                    <span className="bg-muted/40 px-2 py-0.5 rounded border border-border/50 text-foreground text-[10px]">
                      asset: {finding.affected_asset}
                    </span>
                  )}
                  {finding.affected_service && (
                    <span className="bg-muted/40 px-2 py-0.5 rounded border border-border/50 text-foreground text-[10px]">
                      service: {finding.affected_service}
                    </span>
                  )}
                </div>

                {/* Expand / Collapse Toggle for Technical Details */}
                <div className="pt-1 border-t border-border/40 flex items-center justify-between text-xs">
                  <button
                    type="button"
                    onClick={() => toggleExpand(finding.finding_id)}
                    className="flex items-center gap-1 text-[11px] font-medium text-primary hover:text-primary/80 transition-colors"
                  >
                    {isExpanded ? (
                      <>
                        <ChevronDown className="h-3.5 w-3.5" />
                        <span>Hide Reproduction & Proof</span>
                      </>
                    ) : (
                      <>
                        <ChevronRight className="h-3.5 w-3.5" />
                        <span>View Reproduction & Proof</span>
                      </>
                    )}
                  </button>

                  {/* Evidence Vault Quick Access */}
                  {Array.isArray(finding.evidence_ids) && finding.evidence_ids.length > 0 && (
                    <div className="flex items-center gap-1.5">
                      <Lock className="h-3 w-3 text-muted-foreground/60" />
                      <span className="text-[10px] font-mono text-muted-foreground">
                        {finding.evidence_ids.length} proof{finding.evidence_ids.length === 1 ? "" : "s"}
                      </span>
                    </div>
                  )}
                </div>

                {/* Expanded Details: Reproduction Command & Evidence Vault Links */}
                {isExpanded && (
                  <div className="pt-2 space-y-3 border-t border-border/40 animate-in fade-in duration-150">
                    {/* Reproduction Steps */}
                    {finding.reproduction_steps && (
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between text-[11px] font-mono text-muted-foreground">
                          <span className="flex items-center gap-1">
                            <Terminal className="h-3 w-3" />
                            Deterministic Reproduction:
                          </span>
                          <button
                            type="button"
                            onClick={() => handleCopyRepro(finding.reproduction_steps, finding.finding_id)}
                            className="inline-flex items-center gap-1 hover:text-foreground text-[10px]"
                          >
                            {copiedId === finding.finding_id ? (
                              <>
                                <Check className="h-2.5 w-2.5 text-emerald-500" />
                                <span className="text-emerald-500">Copied</span>
                              </>
                            ) : (
                              <>
                                <Copy className="h-2.5 w-2.5" />
                                <span>Copy CLI</span>
                              </>
                            )}
                          </button>
                        </div>
                        <div className="rounded-md bg-muted/40 border border-border/60 p-2.5 font-mono text-[11px] text-foreground overflow-x-auto select-all">
                          <span className="text-muted-foreground select-none">$ </span>
                          {finding.reproduction_steps}
                        </div>
                      </div>
                    )}

                    {/* Impact & Remediation */}
                    {(finding.impact || finding.remediation) && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px]">
                        {finding.impact && (
                          <div className="rounded bg-muted/20 border border-border/40 p-2 space-y-1">
                            <span className="font-semibold text-foreground text-[10px] uppercase tracking-wide">
                              Impact:
                            </span>
                            <p className="text-muted-foreground text-[11px] leading-relaxed">
                              {finding.impact}
                            </p>
                          </div>
                        )}
                        {finding.remediation && (
                          <div className="rounded bg-muted/20 border border-border/40 p-2 space-y-1">
                            <span className="font-semibold text-foreground text-[10px] uppercase tracking-wide">
                              Remediation:
                            </span>
                            <p className="text-muted-foreground text-[11px] leading-relaxed">
                              {finding.remediation}
                            </p>
                          </div>
                        )}
                      </div>
                    )}

                    {/* Evidence Links */}
                    {Array.isArray(finding.evidence_ids) && finding.evidence_ids.length > 0 && (
                      <div className="flex flex-wrap items-center gap-2 pt-1 text-[10px] text-muted-foreground">
                        <span className="font-medium">Evidence Vault Artifacts:</span>
                        {finding.evidence_ids.map((evId) => (
                          <Link
                            key={evId}
                            href={`/assessments/${assessmentId}/evidence?focus=${evId}`}
                            className="inline-flex items-center gap-1 rounded bg-background px-2 py-0.5 text-foreground hover:bg-muted transition-colors border border-border/60 font-mono"
                          >
                            <span>{evId}</span>
                            <ExternalLink className="h-2.5 w-2.5 opacity-60" />
                          </Link>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </CardContent>
    </Card>
  );
}
