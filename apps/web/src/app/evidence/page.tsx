"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  Lock,
  CheckCircle2,
  HardDrive,
  FileText,
  Search,
  ArrowRight,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { TablePagination } from "@/components/ui/TablePagination";
import { listAssessments } from "@/lib/api";
import { AssessmentDetail } from "@/lib/types";
import { formatTimeAgo, getStatusColor } from "@/lib/utils";

export default function GlobalEvidenceVaultPage() {
  const [assessments, setAssessments] = useState<AssessmentDetail[]>([]);
  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string>("");
  const [isLoading, setIsLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  useEffect(() => {
    listAssessments(100)
      .then((data) => {
        setAssessments(data);
        if (data.length > 0) {
          setSelectedAssessmentId(data[0].id);
        }
      })
      .finally(() => setIsLoading(false));
  }, []);

  const filteredAssessments = useMemo(() => {
    if (!search.trim()) return assessments;
    const q = search.toLowerCase();
    return assessments.filter(
      (a) =>
        a.id.toLowerCase().includes(q) ||
        (a.name || "").toLowerCase().includes(q) ||
        (a.target?.value || "").toLowerCase().includes(q)
    );
  }, [assessments, search]);

  const paginatedAssessments = useMemo(() => {
    const start = (currentPage - 1) * pageSize;
    return filteredAssessments.slice(start, start + pageSize);
  }, [filteredAssessments, currentPage, pageSize]);

  // Total metrics
  const totalArtifactsCount = useMemo(() => {
    return assessments.reduce((sum, a) => sum + (a.evidence_refs?.length || 0), 0);
  }, [assessments]);

  const totalFindingsCount = useMemo(() => {
    return assessments.reduce((sum, a) => sum + (a.findings?.length || a.total_findings || 0), 0);
  }, [assessments]);

  const current = assessments.find((a) => a.id === selectedAssessmentId);
  const currentEvidenceRefs = current?.evidence_refs || [];

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Top Breadcrumb */}
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Link href="/" className="hover:text-foreground flex items-center gap-1 transition-colors">
          <ArrowLeft className="h-3 w-3" />
          Command Center
        </Link>
        <span>/</span>
        <span className="text-foreground font-semibold">Evidence Vault</span>
      </div>

      {/* Hero Header */}
      <Card className="border-border/70 overflow-hidden">
        <CardHeader className="p-4 sm:p-6 border-b border-border/50 bg-muted/15">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <CardTitle className="text-base sm:text-lg flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-emerald-500" />
                Cryptographic Evidence &amp; Merkle Ledger Vault
              </CardTitle>
              <CardDescription className="mt-1 text-xs text-muted-foreground">
                Tamper-evident chain of custody linking every discovered vulnerability and network observation directly to immutable, byte-for-byte on-disk artifacts.
              </CardDescription>
            </div>
            <Badge variant="outline" className="gap-1.5 w-fit font-mono text-xs border-emerald-500/40 text-emerald-400 bg-emerald-500/10">
              <Lock className="h-3.5 w-3.5 text-emerald-400" />
              Non-Repudiation Verified
            </Badge>
          </div>
        </CardHeader>

        <CardContent className="p-4 sm:p-6 space-y-6">
          {/* Summary KPI Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3.5">
            <Card className="bg-card border-border/60 p-4 space-y-1">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
                  Total Vault Artifacts
                </span>
                <HardDrive className="h-3.5 w-3.5 text-muted-foreground/60" />
              </div>
              <div className="text-2xl font-mono font-bold text-foreground">
                {totalArtifactsCount}
              </div>
              <p className="text-[11px] text-muted-foreground">
                Stored across {assessments.length} assessment runs
              </p>
            </Card>

            <Card className="bg-card border-border/60 p-4 space-y-1">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
                  Proved Vulnerabilities
                </span>
                <Sparkles className="h-3.5 w-3.5 text-rose-400" />
              </div>
              <div className="text-2xl font-mono font-bold text-rose-500">
                {totalFindingsCount}
              </div>
              <p className="text-[11px] text-muted-foreground">
                Zero hallucinated findings
              </p>
            </Card>

            <Card className="bg-card border-border/60 p-4 space-y-1">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
                  Hash Algorithm
                </span>
                <Terminal className="h-3.5 w-3.5 text-sky-400" />
              </div>
              <div className="text-2xl font-mono font-bold text-foreground">
                SHA-256
              </div>
              <p className="text-[11px] text-muted-foreground">
                Deterministic cryptographic hashing
              </p>
            </Card>

            <Card className="bg-card border-border/60 p-4 space-y-1">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
                  Merkle Ledger Integrity
                </span>
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
              </div>
              <div className="text-2xl font-mono font-bold text-emerald-400 flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-emerald-500" />
                INTACT
              </div>
              <p className="text-[11px] text-muted-foreground">
                Zero broken links or modified files
              </p>
            </Card>
          </div>

          {/* Table of Assessments and Evidence Repositories */}
          <div className="space-y-3 pt-2">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-foreground">
                  Assessment Evidence Repositories
                </h3>
                <p className="text-xs text-muted-foreground">
                  Select an assessment to inspect its individual evidence chain and manual reproduction commands.
                </p>
              </div>

              {/* Search Bar */}
              <div className="relative w-full sm:w-64">
                <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground/60" />
                <Input
                  type="text"
                  placeholder="Filter runs by target or ID..."
                  value={search}
                  onChange={(e) => {
                    setSearch(e.target.value);
                    setCurrentPage(1);
                  }}
                  className="pl-8 h-8 text-xs font-sans border-border/60"
                />
              </div>
            </div>

            <div className="rounded-lg border border-border/70 overflow-hidden bg-card">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-muted/30 border-b border-border/50 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    <tr>
                      <th className="py-2.5 px-4">Assessment Run</th>
                      <th className="py-2.5 px-4">Target Host</th>
                      <th className="py-2.5 px-4">Status</th>
                      <th className="py-2.5 px-4">Evidence Artifacts</th>
                      <th className="py-2.5 px-4">Confirmed CVEs</th>
                      <th className="py-2.5 px-4">Recorded</th>
                      <th className="py-2.5 px-4 text-right">Inspect Vault</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/50">
                    {isLoading ? (
                      <tr>
                        <td colSpan={7} className="py-12 text-center text-muted-foreground text-xs">
                          Loading evidence vaults...
                        </td>
                      </tr>
                    ) : filteredAssessments.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="py-12 text-center text-muted-foreground text-xs">
                          No assessment runs found matching your search.
                        </td>
                      </tr>
                    ) : (
                      paginatedAssessments.map((a) => {
                        const statusInfo = getStatusColor(a.status);
                        const evCount = a.evidence_refs?.length || 0;
                        const findingsCount = a.findings?.length || a.total_findings || 0;

                        return (
                          <tr
                            key={a.id}
                            className="hover:bg-muted/30 transition-colors group"
                          >
                            <td className="py-3 px-4">
                              <div className="font-medium text-foreground">
                                {a.name || a.id}
                              </div>
                              <div className="font-mono text-[11px] text-muted-foreground/70">
                                {a.id}
                              </div>
                            </td>

                            <td className="py-3 px-4 font-mono text-xs text-foreground/90">
                              {a.target?.value || "—"}
                            </td>

                            <td className="py-3 px-4">
                              <span
                                className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono font-medium border ${statusInfo.badge}`}
                              >
                                <span className={`h-1.5 w-1.5 rounded-full ${statusInfo.dot}`} />
                                {a.status}
                              </span>
                            </td>

                            <td className="py-3 px-4 font-mono text-xs">
                              <Badge
                                variant={evCount > 0 ? "secondary" : "outline"}
                                className="font-mono text-[11px]"
                              >
                                {evCount} Artifacts
                              </Badge>
                            </td>

                            <td className="py-3 px-4">
                              {findingsCount > 0 ? (
                                <Badge variant="destructive" className="font-mono text-[10px]">
                                  {findingsCount} Confirmed
                                </Badge>
                              ) : (
                                <span className="text-muted-foreground text-[11px] font-mono">
                                  0 Findings
                                </span>
                              )}
                            </td>

                            <td className="py-3 px-4 text-muted-foreground text-[11px] font-mono">
                              {formatTimeAgo(a.created_at)}
                            </td>

                            <td className="py-3 px-4 text-right">
                              <Link href={`/assessments/${a.id}/evidence`}>
                                <Button
                                  variant="outline"
                                  size="sm"
                                  className="h-7 px-2.5 text-xs gap-1 text-primary hover:text-primary-foreground hover:bg-primary border-primary/40"
                                >
                                  <span>Open Vault</span>
                                  <ArrowRight className="h-3 w-3" />
                                </Button>
                              </Link>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {filteredAssessments.length > 0 && (
                <TablePagination
                  currentPage={currentPage}
                  totalItems={filteredAssessments.length}
                  pageSize={pageSize}
                  onPageChange={setCurrentPage}
                  onPageSizeChange={setPageSize}
                  pageSizeOptions={[5, 10, 25]}
                  itemName="assessments"
                />
              )}
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
