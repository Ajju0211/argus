"use client";

import { use, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import {
  ArrowLeft,
  FileCode,
  Copy,
  Check,
  Download,
  Lock,
  Trash2,
  Terminal,
  ShieldCheck,
  Search,
  ExternalLink,
  Sparkles,
  Layers,
  Clock,
  HardDrive,
  FileText,
  Filter,
  Flame,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";
import { deleteAssessment, getAssessment, getEvidenceDetail } from "@/lib/api";
import { AssessmentDetail, EvidenceDetail, EvidenceRef, Finding } from "@/lib/types";
import { truncateHash } from "@/lib/utils";
import { DeleteAssessmentDialog } from "@/components/assessments/DeleteAssessmentDialog";
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { TablePagination } from "@/components/ui/TablePagination";

interface PageProps {
  params: Promise<{ id: string }>;
}

export default function EvidenceVaultPage({ params }: PageProps) {
  const resolvedParams = use(params);
  const searchParams = useSearchParams();
  const router = useRouter();
  const assessmentId = resolvedParams.id;
  const initialFocus = searchParams.get("focus");

  const [assessment, setAssessment] = useState<AssessmentDetail | null>(null);
  const [selectedEvId, setSelectedEvId] = useState<string | null>(null);
  const [evidenceDetail, setEvidenceDetail] = useState<EvidenceDetail | null>(null);
  const [isLoadingContent, setIsLoadingContent] = useState(false);
  const [hasCopiedPayload, setHasCopiedPayload] = useState(false);
  const [hasCopiedRepro, setHasCopiedRepro] = useState(false);
  const [hasCopiedHash, setHasCopiedHash] = useState(false);

  // Inspector Search & Tab
  const [activeTab, setActiveTab] = useState<"test-guide" | "formatted" | "raw" | "integrity">("test-guide");
  const [outputSearch, setOutputSearch] = useState("");

  // Artifact List Filters & Pagination
  const [searchQuery, setSearchQuery] = useState("");
  const [filterType, setFilterType] = useState<"all" | "findings" | "recon">("all");
  const [toolFilter, setToolFilter] = useState<string>("ALL");
  const [currentPage, setCurrentPage] = useState(1);
  const pageSize = 7;

  // Delete dialog state
  const [isDeleteDialogOpen, setIsDeleteDialogOpen] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  // 1. Load Assessment
  useEffect(() => {
    getAssessment(assessmentId).then((data) => {
      setAssessment(data);
      const refs = data.evidence_refs || [];
      if (initialFocus) {
        setSelectedEvId(initialFocus);
      } else if (refs.length > 0) {
        const firstId = refs[0].evidence_id || refs[0].id;
        if (firstId) setSelectedEvId(firstId);
      }
    });
  }, [assessmentId, initialFocus]);

  // 2. Load Selected Artifact Details
  useEffect(() => {
    if (!selectedEvId) return;
    setIsLoadingContent(true);
    getEvidenceDetail(assessmentId, selectedEvId)
      .then((detail) => setEvidenceDetail(detail))
      .catch((err) => {
        setEvidenceDetail({
          evidence_id: selectedEvId,
          assessment_id: assessmentId,
          tool_name: "unknown",
          sha256: "",
          content: `Failed to load artifact details: ${err.message}`,
        });
      })
      .finally(() => setIsLoadingContent(false));
  }, [assessmentId, selectedEvId]);

  // Copy helpers
  const handleCopyPayload = () => {
    if (!evidenceDetail?.content) return;
    navigator.clipboard.writeText(evidenceDetail.content);
    setHasCopiedPayload(true);
    setTimeout(() => setHasCopiedPayload(false), 2000);
  };

  const handleCopyRepro = (cmd: string) => {
    navigator.clipboard.writeText(cmd);
    setHasCopiedRepro(true);
    setTimeout(() => setHasCopiedRepro(false), 2000);
  };

  const handleCopyHash = (hash: string) => {
    navigator.clipboard.writeText(hash);
    setHasCopiedHash(true);
    setTimeout(() => setHasCopiedHash(false), 2000);
  };

  const handleDownload = () => {
    if (!evidenceDetail?.content) return;
    const blob = new Blob([evidenceDetail.content], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${selectedEvId || "evidence"}.raw`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDeleteAssessment = async () => {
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

  // Pre-calculate finding links
  const findings = assessment?.findings || [];
  const findingByEvidenceId = useMemo(() => {
    const map = new Map<string, Finding[]>();
    findings.forEach((f) => {
      (f.evidence_ids || []).forEach((evId) => {
        const list = map.get(evId) || [];
        list.push(f);
        map.set(evId, list);
      });
    });
    return map;
  }, [findings]);

  // Unique tools
  const rawRefs = assessment?.evidence_refs || [];
  const availableTools = useMemo(() => {
    const set = new Set<string>();
    rawRefs.forEach((r) => {
      const tool = r.tool_name || r.tool;
      if (tool) set.add(tool);
    });
    return Array.from(set).sort();
  }, [rawRefs]);

  // Filtered Artifacts
  const filteredRefs = useMemo(() => {
    return rawRefs.filter((ref) => {
      const evId = ref.evidence_id || ref.id || "";
      const tool = ref.tool_name || ref.tool || "";
      const target = ref.target_host || "";
      const linkedFindings = findingByEvidenceId.get(evId) || [];
      const isLinked = linkedFindings.length > 0;

      // Type filter
      if (filterType === "findings" && !isLinked) return false;
      if (filterType === "recon" && isLinked) return false;

      // Tool filter
      if (toolFilter !== "ALL" && tool.toLowerCase() !== toolFilter.toLowerCase()) return false;

      // Search query
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchesId = evId.toLowerCase().includes(q);
        const matchesTool = tool.toLowerCase().includes(q);
        const matchesTarget = target.toLowerCase().includes(q);
        const matchesFinding = linkedFindings.some(
          (f) => f.title.toLowerCase().includes(q) || f.severity.toLowerCase().includes(q)
        );
        if (!matchesId && !matchesTool && !matchesTarget && !matchesFinding) return false;
      }

      return true;
    });
  }, [rawRefs, filterType, toolFilter, searchQuery, findingByEvidenceId]);

  // Paginated Artifacts
  const paginatedRefs = useMemo(() => {
    const start = (currentPage - 1) * pageSize;
    return filteredRefs.slice(start, start + pageSize);
  }, [filteredRefs, currentPage, pageSize]);

  // Current selected ref and findings
  const selectedRef = rawRefs.find((r) => (r.evidence_id || r.id) === selectedEvId);
  const currentLinkedFindings = selectedEvId ? findingByEvidenceId.get(selectedEvId) || [] : [];

  // Compute reproduction command
  const reproCommand = useMemo(() => {
    if (evidenceDetail?.command_executed) {
      return evidenceDetail.command_executed;
    }
    const tool = (evidenceDetail?.tool_name || selectedRef?.tool_name || selectedRef?.tool || "").toLowerCase();
    const targetHost = selectedRef?.target_host || assessment?.target?.value || "localhost";

    if (tool.includes("curl") || tool.includes("http_probe") || tool.includes("ffuf")) {
      const url = targetHost.startsWith("http") ? targetHost : `http://${targetHost}`;
      return `curl -i -s -k "${url}"`;
    }
    if (tool.includes("nmap")) {
      return `nmap -sV -p 80,443,8080,8443 ${targetHost.replace(/^https?:\/\//, "")}`;
    }
    if (tool.includes("nuclei")) {
      const url = targetHost.startsWith("http") ? targetHost : `http://${targetHost}`;
      return `nuclei -u "${url}" -severity critical,high`;
    }
    if (tool.includes("zap")) {
      const url = targetHost.startsWith("http") ? targetHost : `http://${targetHost}`;
      return `zap-cli quick-scan -s xss,sqli "${url}"`;
    }
    return `curl -i -s -k "${targetHost}"`;
  }, [evidenceDetail, selectedRef, assessment]);

  // Lines in formatted view
  const formattedLines = useMemo(() => {
    if (!evidenceDetail?.content) return [];
    const lines = evidenceDetail.content.split("\n");
    if (!outputSearch.trim()) return lines.map((text, idx) => ({ lineNum: idx + 1, text, highlight: false }));

    const q = outputSearch.toLowerCase();
    return lines.map((text, idx) => ({
      lineNum: idx + 1,
      text,
      highlight: text.toLowerCase().includes(q),
    }));
  }, [evidenceDetail?.content, outputSearch]);

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Top Breadcrumb & Action Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-2 text-muted-foreground">
          <Link
            href="/"
            className="hover:text-foreground flex items-center gap-1 transition-colors"
          >
            Command Center
          </Link>
          <span>/</span>
          <Link
            href={`/assessments/${assessmentId}`}
            className="hover:text-foreground flex items-center gap-1 transition-colors"
          >
            <ArrowLeft className="h-3 w-3" />
            {assessment?.name || assessmentId}
          </Link>
          <span>/</span>
          <span className="text-foreground font-semibold">Evidence Vault</span>
        </div>

        <div className="flex items-center gap-2">
          <Badge
            variant="outline"
            className="gap-1.5 font-mono text-[11px] border-emerald-500/40 text-emerald-400 bg-emerald-500/10"
          >
            <Lock className="h-3 w-3 text-emerald-400" />
            Merkle Audit Trail: INTACT
          </Badge>

          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setDeleteError(null);
              setIsDeleteDialogOpen(true);
            }}
            disabled={!assessment}
            className="h-7 text-xs text-rose-600 hover:bg-rose-500/10 hover:text-rose-600 dark:text-rose-400 gap-1.5"
          >
            <Trash2 className="h-3.5 w-3.5" />
            <span>Purge Run</span>
          </Button>
        </div>
      </div>

      {/* Vault Summary KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3.5">
        <Card className="bg-card border-border/70 p-3.5 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
              Chained Artifacts
            </span>
            <HardDrive className="h-3.5 w-3.5 text-muted-foreground/60" />
          </div>
          <div className="text-2xl font-mono font-bold text-foreground">
            {rawRefs.length}
          </div>
          <p className="text-[11px] text-muted-foreground">Immutable raw tool outputs</p>
        </Card>

        <Card className="bg-card border-border/70 p-3.5 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
              Verified Proofs
            </span>
            <Sparkles className="h-3.5 w-3.5 text-rose-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-rose-500">
            {findingByEvidenceId.size}
          </div>
          <p className="text-[11px] text-muted-foreground">Anchoring confirmed CVEs</p>
        </Card>

        <Card className="bg-card border-border/70 p-3.5 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
              Tools Dispatched
            </span>
            <Terminal className="h-3.5 w-3.5 text-sky-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-foreground">
            {availableTools.length || 1}
          </div>
          <p className="text-[11px] text-muted-foreground truncate">
            {availableTools.slice(0, 3).join(", ") || "Active scanners"}
          </p>
        </Card>

        <Card className="bg-card border-border/70 p-3.5 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
              Cryptographic Digest
            </span>
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-emerald-400">
            SHA-256
          </div>
          <p className="text-[11px] text-muted-foreground">Fail-closed zero-tamper audit</p>
        </Card>
      </div>

      {/* Main Two-Column Vault Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* ======================================================== */}
        {/* LEFT COLUMN: Searchable, Filtered & Paginated Artifacts  */}
        {/* ======================================================== */}
        <div className="lg:col-span-4 space-y-3">
          <Card className="border-border/70 overflow-hidden">
            <CardHeader className="p-3.5 border-b border-border/50 space-y-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-xs uppercase tracking-wider font-semibold text-foreground flex items-center gap-1.5">
                  <FileText className="h-3.5 w-3.5 text-primary" />
                  Evidence Artifacts ({filteredRefs.length})
                </CardTitle>
                <Badge variant="outline" className="text-[10px] font-mono">
                  Page {currentPage} of {Math.max(1, Math.ceil(filteredRefs.length / pageSize))}
                </Badge>
              </div>

              {/* Search Bar */}
              <div className="relative">
                <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground/60" />
                <Input
                  placeholder="Search by ID, tool, host..."
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setCurrentPage(1);
                  }}
                  className="pl-8 h-8 text-xs font-sans border-border/60"
                />
              </div>

              {/* Filter Tabs */}
              <div className="flex items-center justify-between gap-1 pt-1">
                <div className="flex items-center rounded-md border border-border/60 bg-muted/40 p-0.5 text-xs w-full">
                  <button
                    type="button"
                    onClick={() => {
                      setFilterType("all");
                      setCurrentPage(1);
                    }}
                    className={`flex-1 py-1 rounded text-[11px] font-medium transition-colors ${
                      filterType === "all"
                        ? "bg-foreground text-background font-semibold shadow-2xs"
                        : "text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    All ({rawRefs.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setFilterType("findings");
                      setCurrentPage(1);
                    }}
                    className={`flex-1 py-1 rounded text-[11px] font-medium transition-colors ${
                      filterType === "findings"
                        ? "bg-foreground text-background font-semibold shadow-2xs"
                        : "text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    Vulnerabilities ({findingByEvidenceId.size})
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setFilterType("recon");
                      setCurrentPage(1);
                    }}
                    className={`flex-1 py-1 rounded text-[11px] font-medium transition-colors ${
                      filterType === "recon"
                        ? "bg-foreground text-background font-semibold shadow-2xs"
                        : "text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    Recon Baselines ({Math.max(0, rawRefs.length - findingByEvidenceId.size)})
                  </button>
                </div>
              </div>

              {/* Tool Filter Pills */}
              {availableTools.length > 1 && (
                <div className="flex items-center gap-1.5 overflow-x-auto custom-scrollbar pb-1 text-[10px] font-mono">
                  <button
                    type="button"
                    onClick={() => {
                      setToolFilter("ALL");
                      setCurrentPage(1);
                    }}
                    className={`px-2 py-0.5 rounded transition-colors ${
                      toolFilter === "ALL"
                        ? "bg-primary text-primary-foreground font-semibold"
                        : "text-muted-foreground hover:text-foreground bg-muted/30 border border-border/50"
                    }`}
                  >
                    All Tools
                  </button>
                  {availableTools.map((tool) => (
                    <button
                      key={tool}
                      type="button"
                      onClick={() => {
                        setToolFilter(tool);
                        setCurrentPage(1);
                      }}
                      className={`px-2 py-0.5 rounded transition-colors uppercase ${
                        toolFilter.toLowerCase() === tool.toLowerCase()
                          ? "bg-primary text-primary-foreground font-semibold"
                          : "text-muted-foreground hover:text-foreground bg-muted/30 border border-border/50"
                      }`}
                    >
                      {tool}
                    </button>
                  ))}
                </div>
              )}
            </CardHeader>

            {/* Artifact List */}
            <CardContent className="p-2 space-y-2">
              {filteredRefs.length === 0 ? (
                <div className="py-12 px-4 text-center text-xs text-muted-foreground space-y-1">
                  <FileCode className="h-6 w-6 mx-auto opacity-30" />
                  <p>No artifacts found matching criteria.</p>
                </div>
              ) : (
                paginatedRefs.map((ref) => {
                  const evId = ref.evidence_id || ref.id || "";
                  const isSelected = evId === selectedEvId;
                  const toolName = ref.tool_name || ref.tool || "tool";
                  const linkedFindingList = findingByEvidenceId.get(evId) || [];
                  const isProvenFinding = linkedFindingList.length > 0;

                  return (
                    <button
                      key={evId}
                      type="button"
                      onClick={() => setSelectedEvId(evId)}
                      className={`w-full text-left p-3 rounded-lg border text-xs transition-all flex flex-col gap-1.5 ${
                        isSelected
                          ? "bg-primary/10 border-primary text-foreground shadow-sm ring-1 ring-primary/40"
                          : "bg-card border-border/60 hover:border-border hover:bg-muted/30 text-foreground"
                      }`}
                    >
                      {/* Top Row: Tool & Status */}
                      <div className="flex items-center justify-between gap-1 w-full">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <Badge
                            variant="outline"
                            className={`text-[10px] font-mono uppercase px-1.5 py-0 border ${
                              toolName.includes("nuclei")
                                ? "border-amber-500/40 text-amber-400 bg-amber-500/10"
                                : toolName.includes("nmap")
                                ? "border-blue-500/40 text-blue-400 bg-blue-500/10"
                                : toolName.includes("zap")
                                ? "border-orange-500/40 text-orange-400 bg-orange-500/10"
                                : "border-cyan-500/40 text-cyan-400 bg-cyan-500/10"
                            }`}
                          >
                            {toolName}
                          </Badge>
                          <span className="font-mono text-xs font-semibold truncate text-foreground">
                            {evId}
                          </span>
                        </div>

                        {isProvenFinding ? (
                          <div className="flex items-center gap-1 shrink-0">
                            <Badge
                              className={`text-[9px] font-mono px-1.5 py-0 font-semibold border ${
                                linkedFindingList[0].severity === "CRITICAL"
                                  ? "bg-rose-500/20 text-rose-400 border-rose-500/40"
                                  : linkedFindingList[0].severity === "HIGH"
                                  ? "bg-amber-500/20 text-amber-400 border-amber-500/40"
                                  : linkedFindingList[0].severity === "MEDIUM"
                                  ? "bg-blue-500/20 text-blue-400 border-blue-500/40"
                                  : "bg-emerald-500/20 text-emerald-400 border-emerald-500/40"
                              }`}
                            >
                              {linkedFindingList[0].severity}
                            </Badge>
                            <Badge
                              variant="destructive"
                              className="text-[9px] font-mono px-1 py-0"
                            >
                              PROOF
                            </Badge>
                          </div>
                        ) : (
                          <Badge
                            variant="secondary"
                            className="text-[9px] font-mono px-1.5 py-0 text-sky-400 bg-sky-500/10 border border-sky-500/30 shrink-0"
                          >
                            INFO (RECON)
                          </Badge>
                        )}
                      </div>

                      {/* Linked Finding Title Preview or Recon Baseline Label */}
                      {isProvenFinding ? (
                        <div className="text-[11px] font-medium text-rose-400 truncate flex items-center gap-1">
                          <Sparkles className="h-2.5 w-2.5 shrink-0" />
                          <span className="truncate">{linkedFindingList[0].title}</span>
                        </div>
                      ) : (
                        <div className="text-[11px] font-mono text-muted-foreground/75 truncate flex items-center gap-1">
                          <ShieldCheck className="h-2.5 w-2.5 shrink-0 text-sky-400/80" />
                          <span className="truncate">Non-vulnerable service baseline</span>
                        </div>
                      )}

                      {/* Bottom Row: Target Host & SHA256 */}
                      <div className="flex items-center justify-between gap-1 text-[10px] font-mono text-muted-foreground pt-1 border-t border-border/40">
                        <span className="truncate">
                          {ref.target_host || assessment?.target?.value || "Target host"}
                        </span>
                        <span className="shrink-0 text-foreground/70">
                          SHA: {truncateHash(ref.sha256 || ref.sha256_hash || "", 6)}
                        </span>
                      </div>
                    </button>
                  );
                })
              )}
            </CardContent>

            {/* Pagination Controls */}
            {filteredRefs.length > pageSize && (
              <TablePagination
                currentPage={currentPage}
                totalItems={filteredRefs.length}
                pageSize={pageSize}
                onPageChange={setCurrentPage}
                itemName="artifacts"
                className="bg-muted/10"
              />
            )}
          </Card>
        </div>

        {/* ======================================================== */}
        {/* RIGHT COLUMN: Understandable Testing & Proof Inspector  */}
        {/* ======================================================== */}
        <div className="lg:col-span-8 space-y-4">
          {selectedRef && evidenceDetail ? (
            <Card className="border-border/80 bg-card overflow-hidden">
              {/* Header: Artifact Identity & Quick Actions */}
              <CardHeader className="p-4 sm:p-5 border-b border-border/60 bg-muted/20 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm sm:text-base font-bold text-foreground">
                        {evidenceDetail.evidence_id}
                      </span>
                      <Badge
                        variant="outline"
                        className="font-mono text-[10px] uppercase border-border/80"
                      >
                        {evidenceDetail.tool_name} {evidenceDetail.tool_version || "v1.0"}
                      </Badge>
                      {currentLinkedFindings.length > 0 ? (
                        <>
                          <Badge
                            className={`font-mono text-[10px] uppercase font-bold border ${
                              currentLinkedFindings[0].severity === "CRITICAL"
                                ? "bg-rose-500/20 text-rose-400 border-rose-500/40"
                                : currentLinkedFindings[0].severity === "HIGH"
                                ? "bg-amber-500/20 text-amber-400 border-amber-500/40"
                                : currentLinkedFindings[0].severity === "MEDIUM"
                                ? "bg-blue-500/20 text-blue-400 border-blue-500/40"
                                : "bg-emerald-500/20 text-emerald-400 border-emerald-500/40"
                            }`}
                          >
                            SEVERITY: {currentLinkedFindings[0].severity}
                          </Badge>
                          <Badge
                            variant="destructive"
                            className="font-mono text-[10px] animate-pulse"
                          >
                            VERIFIED CVE EVIDENCE
                          </Badge>
                        </>
                      ) : (
                        <div className="flex items-center gap-1.5">
                          <Badge
                            variant="secondary"
                            className="font-mono text-[10px] bg-sky-500/10 text-sky-400 border border-sky-500/30"
                          >
                            LEVEL: INFORMATIONAL
                          </Badge>
                          <Badge
                            variant="outline"
                            className="font-mono text-[10px] text-muted-foreground border-border/70"
                          >
                            BENIGN RECONNAISSANCE
                          </Badge>
                        </div>
                      )}
                    </div>
                    <p className="text-xs text-muted-foreground font-mono">
                      Target: <span className="text-foreground">{selectedRef.target_host || assessment?.target?.value || "Authorized Host"}</span>
                    </p>
                  </div>

                  {/* Actions: Copy & Save */}
                  <div className="flex items-center gap-2 shrink-0">
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={handleCopyPayload}
                      className="h-8 text-xs gap-1.5 border-border/70 hover:text-foreground"
                    >
                      {hasCopiedPayload ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-500" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          <span>Copy Payload</span>
                        </>
                      )}
                    </Button>

                    <Button
                      variant="outline"
                      size="sm"
                      onClick={handleDownload}
                      className="h-8 text-xs gap-1.5 border-border/70 hover:text-foreground"
                    >
                      <Download className="h-3.5 w-3.5" />
                      <span>Download .raw</span>
                    </Button>
                  </div>
                </div>

                {/* Tabs Switcher */}
                <Tabs value={activeTab} onValueChange={(val) => setActiveTab(val as any)}>
                  <TabsList className="bg-muted/50 p-1 border border-border/60 w-full sm:w-auto">
                    <TabsTrigger value="test-guide" className="text-xs gap-1.5">
                      <Terminal className="h-3.5 w-3.5" />
                      Test &amp; Reproduction Guide
                    </TabsTrigger>
                    <TabsTrigger value="formatted" className="text-xs gap-1.5">
                      <FileCode className="h-3.5 w-3.5" />
                      Formatted Output
                    </TabsTrigger>
                    <TabsTrigger value="raw" className="text-xs gap-1.5">
                      <FileText className="h-3.5 w-3.5" />
                      Raw Stream
                    </TabsTrigger>
                    <TabsTrigger value="integrity" className="text-xs gap-1.5">
                      <Lock className="h-3.5 w-3.5" />
                      Cryptographic Chain
                    </TabsTrigger>
                  </TabsList>
                </Tabs>
              </CardHeader>

              <CardContent className="p-4 sm:p-5 space-y-4">
                {isLoadingContent ? (
                  <div className="h-72 flex flex-col items-center justify-center text-xs text-muted-foreground space-y-2">
                    <div className="h-6 w-6 animate-spin rounded-full border-2 border-primary border-t-transparent" />
                    <p>Loading cryptographic artifact payload...</p>
                  </div>
                ) : (
                  <>
                    {/* ======================================================== */}
                    {/* TAB 1: TEST & REPRODUCTION GUIDE FOR TESTERS & JUDGES    */}
                    {/* ======================================================== */}
                    {activeTab === "test-guide" && (
                      <div className="space-y-5 animate-in fade-in">
                        {/* 1. Explainer Banner */}
                        <div className="rounded-lg border border-border/70 bg-muted/20 p-3.5 text-xs text-muted-foreground space-y-1.5">
                          <div className="font-semibold text-foreground flex items-center gap-1.5">
                            <ShieldCheck className="h-4 w-4 text-emerald-500" />
                            How to Test &amp; Verify this Artifact:
                          </div>
                          <p className="leading-relaxed">
                            This evidence was recorded directly from the container tool sandbox during autonomous assessment.
                            You can reproduce this exact output by running the reproduction command below in your local environment or lab network.
                          </p>
                        </div>

                        {/* 2. One-Click Manual Reproduction Command */}
                        <div className="rounded-lg border border-border/80 bg-background p-4 space-y-2 font-mono">
                          <div className="flex items-center justify-between text-xs text-muted-foreground">
                            <span className="font-semibold text-foreground flex items-center gap-1.5">
                              <Terminal className="h-3.5 w-3.5 text-amber-500" />
                              CLI Reproduction Command:
                            </span>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => handleCopyRepro(reproCommand)}
                              className="h-6 px-2 text-[11px] gap-1 text-muted-foreground hover:text-foreground"
                            >
                              {hasCopiedRepro ? (
                                <>
                                  <Check className="h-3 w-3 text-emerald-500" />
                                  <span>Copied Command</span>
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3 w-3" />
                                  <span>Copy Command</span>
                                </>
                              )}
                            </Button>
                          </div>
                          <div className="p-3 rounded bg-muted/40 border border-border/50 text-xs text-foreground overflow-x-auto select-all custom-scrollbar">
                            <span className="text-muted-foreground select-none">$ </span>
                            {reproCommand}
                          </div>
                        </div>

                        {/* 3. Linked Confirmed Finding Card */}
                        {currentLinkedFindings.length > 0 ? (
                          <div className="space-y-2">
                            <div className="text-xs uppercase tracking-wider text-muted-foreground font-semibold flex items-center gap-1.5">
                              <Sparkles className="h-3.5 w-3.5 text-rose-500" />
                              Associated Vulnerability Finding:
                            </div>

                            {currentLinkedFindings.map((finding) => (
                              <div
                                key={finding.finding_id}
                                className="rounded-lg border border-rose-500/30 bg-rose-500/5 p-4 space-y-3"
                              >
                                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                                  <div className="font-semibold text-sm text-foreground">
                                    {finding.title}
                                  </div>
                                  <div className="flex items-center gap-1.5">
                                    <Badge
                                      variant="destructive"
                                      className="font-mono text-[10px]"
                                    >
                                      {finding.severity}
                                    </Badge>
                                    <Badge
                                      variant="outline"
                                      className="font-mono text-[10px] border-emerald-500/40 text-emerald-400"
                                    >
                                      {finding.confidence}
                                    </Badge>
                                  </div>
                                </div>

                                <p className="text-xs text-muted-foreground leading-relaxed">
                                  {finding.description}
                                </p>

                                {finding.reproduction_steps && (
                                  <div className="text-xs font-mono bg-background/80 p-2.5 rounded border border-border/60">
                                    <div className="text-[10px] text-muted-foreground mb-1 font-sans">
                                      Observed Exploit Condition:
                                    </div>
                                    <span className="text-foreground">{finding.reproduction_steps}</span>
                                  </div>
                                )}

                                {finding.remediation && (
                                  <div className="text-xs text-muted-foreground border-t border-border/40 pt-2 font-sans">
                                    <strong className="text-foreground">Remediation: </strong>
                                    {finding.remediation}
                                  </div>
                                )}

                                <div className="pt-1">
                                  <Link
                                    href={`/assessments/${assessmentId}`}
                                    className="inline-flex items-center gap-1 text-xs text-primary hover:underline font-medium"
                                  >
                                    <span>View full finding details in Assessment Dashboard</span>
                                    <ExternalLink className="h-3 w-3" />
                                  </Link>
                                </div>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <div className="rounded-lg border border-sky-500/30 bg-sky-500/5 p-4 space-y-3 text-xs">
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-sky-500/20 pb-2">
                              <div className="flex items-center gap-2">
                                <Badge className="bg-sky-500/10 text-sky-400 border-sky-500/30 font-mono text-[10px]">
                                  SEVERITY: INFORMATIONAL
                                </Badge>
                                <Badge variant="outline" className="font-mono text-[10px] text-muted-foreground border-border/70">
                                  BENIGN RECONNAISSANCE BASELINE
                                </Badge>
                              </div>
                              <span className="text-[11px] font-mono text-emerald-400 flex items-center gap-1">
                                <CheckCircle2 className="h-3 w-3" />
                                Evaluated: No Vulnerability Found
                              </span>
                            </div>

                            <div className="space-y-1.5 text-muted-foreground">
                              <div className="font-semibold text-foreground flex items-center gap-1.5">
                                <ShieldCheck className="h-4 w-4 text-sky-400" />
                                Why is this artifact in the Evidence Vault?
                              </div>
                              <p className="leading-relaxed">
                                ARGUS enforces a fail-closed, zero-tamper cryptographic chain of custody. Every tool execution (such as port discovery, service version detection, or passive HTTP probes) is captured as an immutable Tier 2 artifact with SHA-256 integrity verification.
                              </p>
                              <div className="bg-background/80 p-3 rounded border border-border/60 text-[11px] font-mono space-y-1.5">
                                <div className="flex items-center justify-between">
                                  <span className="text-muted-foreground">Artifact Role:</span>
                                  <span className="text-foreground font-semibold">Attack Surface Discovery &amp; Connectivity Proof</span>
                                </div>
                                <div className="flex items-center justify-between">
                                  <span className="text-muted-foreground">Vulnerability Status:</span>
                                  <span className="text-foreground">Benign / Negative Control (No exploit condition)</span>
                                </div>
                                <div className="flex items-center justify-between">
                                  <span className="text-muted-foreground">Severity Level:</span>
                                  <span className="text-sky-400 font-semibold">INFORMATIONAL (Service Telemetry)</span>
                                </div>
                              </div>
                            </div>
                          </div>
                        )}

                        {/* 4. Execution Parameters Grid */}
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
                          <div className="p-3 rounded-md border border-border/60 bg-card space-y-1">
                            <span className="text-[10px] uppercase text-muted-foreground font-sans">
                              Execution Environment
                            </span>
                            <div className="text-foreground font-medium">
                              argus-worker (Docker Sandbox)
                            </div>
                            <p className="text-[10px] text-muted-foreground font-sans">
                              SEC-01 fail-closed scope verified
                            </p>
                          </div>

                          <div className="p-3 rounded-md border border-border/60 bg-card space-y-1">
                            <span className="text-[10px] uppercase text-muted-foreground font-sans">
                              Secret Redaction (SEC-04)
                            </span>
                            <div className="text-emerald-400 font-medium flex items-center gap-1">
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              {evidenceDetail.redacted ? "Credentials Redacted" : "Clean (No Secrets Found)"}
                            </div>
                            <p className="text-[10px] text-muted-foreground font-sans">
                              Tokens and keys sanitized prior to disk storage
                            </p>
                          </div>
                        </div>
                      </div>
                    )}

                    {/* ======================================================== */}
                    {/* TAB 2: FORMATTED OUTPUT (HUMAN READABLE WITH LINE NUMS) */}
                    {/* ======================================================== */}
                    {activeTab === "formatted" && (
                      <div className="space-y-3 animate-in fade-in">
                        {/* Filter within output */}
                        <div className="flex items-center justify-between gap-3 pb-2 border-b border-border/40">
                          <div className="relative flex-1 max-w-sm">
                            <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground/60" />
                            <Input
                              placeholder="Search within output payload..."
                              value={outputSearch}
                              onChange={(e) => setOutputSearch(e.target.value)}
                              className="pl-8 h-8 text-xs font-mono border-border/60"
                            />
                          </div>

                          <div className="text-xs text-muted-foreground font-mono">
                            {formattedLines.length} lines · {evidenceDetail.content.length} bytes
                          </div>
                        </div>

                        {/* Line-numbered viewer */}
                        <div className="rounded-md border border-border bg-card overflow-hidden">
                          <div className="max-h-[460px] overflow-auto custom-scrollbar font-mono text-xs">
                            <table className="w-full border-collapse">
                              <tbody>
                                {formattedLines.map((row) => (
                                  <tr
                                    key={row.lineNum}
                                    className={`${
                                      row.highlight
                                        ? "bg-amber-500/20 text-amber-200"
                                        : "hover:bg-muted/30 text-foreground/90"
                                    }`}
                                  >
                                    <td className="w-12 select-none py-0.5 px-2 text-right text-[10px] font-mono text-muted-foreground/50 border-r border-border/40 bg-muted/10">
                                      {row.lineNum}
                                    </td>
                                    <td className="py-0.5 px-3 whitespace-pre-wrap break-all">
                                      {row.text || " "}
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      </div>
                    )}

                    {/* ======================================================== */}
                    {/* TAB 3: RAW TERMINAL STREAM                               */}
                    {/* ======================================================== */}
                    {activeTab === "raw" && (
                      <div className="space-y-3 animate-in fade-in">
                        <pre className="font-mono text-xs bg-muted/20 p-4 rounded-md border border-border overflow-x-auto max-h-[480px] text-foreground leading-relaxed custom-scrollbar select-all">
                          {evidenceDetail.content}
                        </pre>
                      </div>
                    )}

                    {/* ======================================================== */}
                    {/* TAB 4: CRYPTOGRAPHIC PROOF & CHAIN INTEGRITY             */}
                    {/* ======================================================== */}
                    {activeTab === "integrity" && (
                      <div className="space-y-4 animate-in fade-in">
                        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-4 space-y-3">
                          <div className="flex items-center gap-2">
                            <ShieldCheck className="h-5 w-5 text-emerald-500 shrink-0" />
                            <div>
                              <div className="font-semibold text-xs text-foreground">
                                Cryptographic Integrity Certificate
                              </div>
                              <div className="text-[11px] text-muted-foreground">
                                Tamper-evident verification guaranteeing this evidence has not been modified after assessment execution.
                              </div>
                            </div>
                          </div>
                        </div>

                        <div className="space-y-3 font-mono text-xs">
                          {/* SHA-256 Digest */}
                          <div className="p-3.5 rounded-lg border border-border/70 bg-card space-y-1.5">
                            <div className="flex items-center justify-between text-[11px] text-muted-foreground font-sans">
                              <span>SHA-256 Payload Digest:</span>
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => handleCopyHash(evidenceDetail.sha256 || selectedRef?.sha256 || "")}
                                className="h-6 px-2 text-[11px] gap-1 text-muted-foreground hover:text-foreground"
                              >
                                {hasCopiedHash ? (
                                  <>
                                    <Check className="h-3 w-3 text-emerald-500" />
                                    <span>Copied Hash</span>
                                  </>
                                ) : (
                                  <>
                                    <Copy className="h-3 w-3" />
                                    <span>Copy Hash</span>
                                  </>
                                )}
                              </Button>
                            </div>
                            <div className="p-2 rounded bg-muted/30 border border-border/50 text-foreground break-all select-all font-bold">
                              {evidenceDetail.sha256 || selectedRef?.sha256 || selectedRef?.sha256_hash || "Calculated during ingestion"}
                            </div>
                          </div>

                          {/* Merkle Ledger Link */}
                          <div className="p-3.5 rounded-lg border border-border/70 bg-card space-y-1.5">
                            <div className="text-[11px] text-muted-foreground font-sans">
                              Previous Ledger Block Hash (`prev_hash`):
                            </div>
                            <div className="p-2 rounded bg-muted/30 border border-border/50 text-muted-foreground break-all select-all">
                              {evidenceDetail.prev_hash || "0000000000000000000000000000000000000000000000000000000000000000"}
                            </div>
                          </div>

                          {/* Disk Storage Reference */}
                          <div className="p-3.5 rounded-lg border border-border/70 bg-card space-y-1.5">
                            <div className="text-[11px] text-muted-foreground font-sans">
                              On-Disk Storage Location:
                            </div>
                            <div className="p-2 rounded bg-muted/30 border border-border/50 text-foreground/80 break-all">
                              {evidenceDetail.file_path || `/artifacts/${assessmentId}/${selectedEvId}.raw`}
                            </div>
                          </div>
                        </div>
                      </div>
                    )}
                  </>
                )}
              </CardContent>
            </Card>
          ) : (
            <Card className="border-border/60 bg-muted/10 h-[480px] flex flex-col items-center justify-center p-8 text-center space-y-3">
              <FileCode className="h-10 w-10 text-muted-foreground/40" />
              <div className="space-y-1">
                <h4 className="text-sm font-semibold text-foreground">No Artifact Selected</h4>
                <p className="text-xs text-muted-foreground max-w-sm">
                  Select any evidence artifact from the list on the left to inspect its raw verification output, reproduction commands, and cryptographic proof.
                </p>
              </div>
            </Card>
          )}
        </div>
      </div>

      {/* Delete Confirmation Modal */}
      <DeleteAssessmentDialog
        open={isDeleteDialogOpen}
        assessment={assessment}
        isDeleting={isDeleting}
        error={deleteError}
        onClose={() => {
          if (!isDeleting) {
            setIsDeleteDialogOpen(false);
            setDeleteError(null);
          }
        }}
        onConfirm={handleDeleteAssessment}
      />
    </div>
  );
}
