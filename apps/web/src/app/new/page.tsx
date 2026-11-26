"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertCircle,
  ArrowLeft,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  Code,
  Copy,
  Crosshair,
  FileCode,
  FileText,
  Globe,
  HelpCircle,
  Info,
  Loader2,
  Lock,
  Radio,
  RefreshCw,
  Rocket,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Terminal,
  Upload,
  Wand2,
  X,
} from "lucide-react";
import {
  createAssessment,
  getCapabilities,
  interpretScopeFileWithAI,
  interpretScopeWithAI,
  parseScope,
  parseScopeFile,
  ScopeParseResponse,
} from "@/lib/api";
import { CapabilitiesResponse } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { TablePagination } from "@/components/ui/TablePagination";

type ObjectiveChoice = "find_cve" | "autonomous_pentest";

interface PresetExample {
  title: string;
  badge: string;
  prompt: string;
}

const PRESET_EXAMPLES: PresetExample[] = [
  {
    title: "Local Web Service",
    badge: "Localhost :8088",
    prompt: "Inspect the web application running at http://localhost:8088. Assess for vulnerabilities and security misconfigurations, but do not scan port 22.",
  },
  {
    title: "Mock Target Lab",
    badge: "Docker Lab :8080",
    prompt: "Test the mock target lab application at http://mock-target-lab:8080. Identify CVEs and test application attack vectors.",
  },
  {
    title: "Internal Subnet",
    badge: "CIDR 192.168.1.0/24",
    prompt: "Perform reconnaissance and vulnerability identification across internal subnet 192.168.1.0/24. Focus on web ports 80, 443, and 8080. Keep administrative ports excluded.",
  },
];

function errorResult(message: string): ScopeParseResponse {
  return {
    is_valid: false,
    scope_hash: null,
    format_detected: "UNKNOWN",
    parsing_confidence: "DETERMINISTIC",
    read_back: null,
    normalized_yaml: null,
    errors: [message],
    warnings: [],
  };
}

export default function NewAssessmentPage() {
  const router = useRouter();
  const isDevMode = process.env.NEXT_PUBLIC_ARGUS_DEV_MODE === "true";

  // Scope source & intake
  const [sourceText, setSourceText] = useState("");
  const [uploadedFile, setUploadedFile] = useState<File | null>(null);
  const [intakeMode, setIntakeMode] = useState<"text" | "file">("text");
  const [useAiAssistant, setUseAiAssistant] = useState(true);
  const [isAiInterpreting, setIsAiInterpreting] = useState(false);
  const [showYamlPreview, setShowYamlPreview] = useState(false);
  const [copiedYaml, setCopiedYaml] = useState(false);
  const [isDragOver, setIsDragOver] = useState(false);

  // Read-back & parsing state
  const [parseResult, setParseResult] = useState<ScopeParseResponse | null>(null);
  const [isParsing, setIsParsing] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [copiedHash, setCopiedHash] = useState(false);
  const [selectedObjective, setSelectedObjective] = useState<ObjectiveChoice>("find_cve");

  // Optional Assessment Metadata & Tuning
  const [assessmentName, setAssessmentName] = useState("");
  const [showAdvancedSettings, setShowAdvancedSettings] = useState(false);

  // Developer-only overrides (hidden unless NEXT_PUBLIC_ARGUS_DEV_MODE=true)
  const [devTarget, setDevTarget] = useState("");
  const [devPorts, setDevPorts] = useState("");
  const [maxIterations, setMaxIterations] = useState(10);
  const [flagPattern, setFlagPattern] = useState("");

  const fileInputRef = useRef<HTMLInputElement>(null);
  const submitErrorRef = useRef<HTMLDivElement>(null);
  const requestIdRef = useRef(0);

  // Capabilities & stack readiness
  const [capabilities, setCapabilities] = useState<CapabilitiesResponse | null>(null);

  useEffect(() => {
    let active = true;
    const loadCaps = async () => {
      try {
        const data = await getCapabilities();
        if (active) setCapabilities(data);
      } catch {
        // Handled through readiness UI
      }
    };
    loadCaps();
    const interval = setInterval(loadCaps, 10000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  const isLiveReady =
    !capabilities || capabilities.execution_mode === "simulation" || capabilities.bifrost_reachable;

  const applyParseResult = useCallback((result: ScopeParseResponse, resetObjective: boolean) => {
    setParseResult(result);
    if (!resetObjective) return;
    const summary = result.read_back?.summary;
    if (result.is_valid && summary?.objective?.type) {
      setSelectedObjective(
        summary.objective.type === "autonomous_pentest" ? "autonomous_pentest" : "find_cve"
      );
    } else {
      setSelectedObjective("find_cve");
    }
  }, []);

  const runParse = useCallback(
    async (operation: () => Promise<ScopeParseResponse>, resetObjective: boolean) => {
      const requestId = requestIdRef.current + 1;
      requestIdRef.current = requestId;
      setIsParsing(true);
      setSubmitError(null);
      try {
        const result = await operation();
        if (requestIdRef.current === requestId) {
          applyParseResult(result, resetObjective);
        }
      } catch (err: unknown) {
        if (requestIdRef.current === requestId) {
          applyParseResult(
            errorResult(
              err instanceof Error
                ? err.message
                : "Network error communicating with the scope reader."
            ),
            resetObjective
          );
        }
      } finally {
        if (requestIdRef.current === requestId) {
          setIsParsing(false);
          setIsAiInterpreting(false);
        }
      }
    },
    [applyParseResult]
  );

  // Debounced parse for typed/pasted text with automatic AI interpretation
  useEffect(() => {
    if (uploadedFile) return;
    const content = sourceText.trim();
    if (!content) {
      requestIdRef.current += 1;
      setParseResult(null);
      setIsParsing(false);
      return;
    }
    const timer = setTimeout(() => {
      void runParse(
        () =>
          parseScope(
            sourceText,
            undefined,
            devPorts.trim() || undefined,
            devTarget.trim() || undefined,
            useAiAssistant
          ),
        true
      );
    }, 600);
    return () => clearTimeout(timer);
  }, [sourceText, uploadedFile, useAiAssistant, devPorts, devTarget, runParse]);

  // Re-parse uploaded file when AI toggle or dev overrides change
  useEffect(() => {
    if (!uploadedFile) return;
    void runParse(
      () =>
        parseScopeFile(
          uploadedFile,
          useAiAssistant,
          devPorts.trim() || undefined,
          devTarget.trim() || undefined
        ),
      true
    );
  }, [uploadedFile, useAiAssistant, devPorts, devTarget, runParse]);

  const handleInterpretWithAI = async () => {
    if (uploadedFile) {
      setIsAiInterpreting(true);
      await runParse(
        () =>
          interpretScopeFileWithAI(
            uploadedFile,
            devPorts.trim() || undefined,
            devTarget.trim() || undefined
          ),
        true
      );
      return;
    }
    const content = sourceText.trim();
    if (!content) return;
    setIsAiInterpreting(true);
    await runParse(
      () =>
        interpretScopeWithAI(
          sourceText,
          undefined,
          devPorts.trim() || undefined,
          devTarget.trim() || undefined
        ),
      true
    );
  };

  const handleCopyYaml = () => {
    if (!parseResult?.normalized_yaml) return;
    void navigator.clipboard.writeText(parseResult.normalized_yaml);
    setCopiedYaml(true);
    setTimeout(() => setCopiedYaml(false), 2000);
  };

  const handleFile = (file: File) => {
    setSubmitError(null);
    setSourceText("");
    setUploadedFile(file);
    setIntakeMode("file");
  };

  const handleDrop = (event: React.DragEvent) => {
    event.preventDefault();
    setIsDragOver(false);
    const file = event.dataTransfer.files?.[0];
    if (file) handleFile(file);
  };

  const handleClearSource = () => {
    requestIdRef.current += 1;
    setSubmitError(null);
    setUploadedFile(null);
    setSourceText("");
    setParseResult(null);
    setIsParsing(false);
    setIsAiInterpreting(false);
    if (fileInputRef.current) fileInputRef.current.value = "";
  };

  const handleTextChange = (value: string) => {
    setSubmitError(null);
    if (uploadedFile) {
      setUploadedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
    setSourceText(value);
  };

  const handleCopyHash = () => {
    if (!parseResult?.scope_hash) return;
    void navigator.clipboard.writeText(parseResult.scope_hash);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 2000);
  };

  const applyPreset = (preset: PresetExample) => {
    setIntakeMode("text");
    setUploadedFile(null);
    setSourceText(preset.prompt);
  };

  const summary = parseResult?.read_back?.summary;
  const isScopeValid = Boolean(parseResult?.is_valid && parseResult.scope_hash);
  const isScopeRejected = Boolean(
    parseResult && (!parseResult.is_valid || (parseResult.errors && parseResult.errors.length > 0))
  );

  const hostTable = summary?.host_table ?? [];
  const [hostTablePage, setHostTablePage] = useState(1);
  const hostTablePageSize = 6;
  const paginatedHostTable = useMemo(() => {
    const start = (hostTablePage - 1) * hostTablePageSize;
    return hostTable.slice(start, start + hostTablePageSize);
  }, [hostTable, hostTablePage]);

  const notTreatedAsScope = summary?.not_treated_as_scope ?? parseResult?.not_treated_as_scope ?? [];
  const excludedByScope = summary?.excluded_by_scope ?? [];
  const safetyRules = summary?.builtin_safety_rules ?? [];
  const fileTypeLabel = parseResult?.file_type || parseResult?.format_detected || "UNKNOWN";
  const hasSource = Boolean(uploadedFile || sourceText.trim());
  const canConfirm = isScopeValid && selectedObjective !== null && isLiveReady;

  const executionModeLabel = !capabilities
    ? "Checking environment"
    : capabilities.execution_mode === "simulation"
    ? "Simulation Mode"
    : isLiveReady
    ? "Live Execution Ready"
    : "AI Gateway Offline";

  const handleLaunch = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!parseResult?.scope_hash || !parseResult.is_valid) {
      setSubmitError("Provide a target or scope document that validates successfully before confirming.");
      return;
    }
    if (!selectedObjective) {
      setSubmitError("Select an assessment objective before launching.");
      return;
    }
    if (!isLiveReady) {
      setSubmitError("The execution environment is unavailable. Verify that the AI Gateway is online.");
      return;
    }

    setIsSubmitting(true);
    setSubmitError(null);

    try {
      const objectivePayload: Record<string, unknown> = {
        type: selectedObjective,
        strategy: "full_lifecycle",
        required_hosts: 1,
      };
      if (isDevMode && flagPattern.trim()) {
        objectivePayload.flag_pattern = flagPattern.trim();
      }

      const firstHost = summary?.authorized_targets?.[0];
      const defaultName = firstHost
        ? `Assessment-${firstHost.replace(/[:/.]+/g, "-")}`
        : "Assessment-scope";

      const created = await createAssessment({
        name: assessmentName.trim() || defaultName,
        prompt: sourceText.trim() || undefined,
        scope_yaml: parseResult.normalized_yaml || undefined,
        scope_digest: parseResult.scope_hash,
        require_confirmation: true,
        objective: objectivePayload,
        auto_confirm: true,
        auto_start: true,
        use_ai: true,
        ...(isDevMode
          ? {
              target: devTarget.trim() || undefined,
              ports: devPorts.trim() || undefined,
              max_iterations: Number(maxIterations) || 10,
            }
          : {}),
      });

      router.push(`/assessments/${created.id}`);
    } catch (err: unknown) {
      setSubmitError(err instanceof Error ? err.message : "Failed to create assessment");
      setIsSubmitting(false);
      setTimeout(() => {
        submitErrorRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
      }, 50);
    }
  };

  return (
    <div className="mx-auto w-full max-w-4xl space-y-8 pb-20 pt-2">
      {/* Breadcrumb Navigation */}
      <div className="flex items-center justify-between text-xs text-muted-foreground">
        <Link
          href="/"
          className="inline-flex items-center gap-1.5 hover:text-foreground transition-colors font-medium"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Command Center
        </Link>
        <span className="font-mono text-[11px] text-muted-foreground/80">
          ARGUS Autonomous Security Platform
        </span>
      </div>

      {/* Hero Page Header */}
      <header className="border-b border-border/80 pb-6 flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1.5 max-w-2xl">
          <div className="inline-flex items-center gap-2 text-xs font-mono font-medium text-primary">
            <Shield className="h-3.5 w-3.5" />
            <span>Target Scoping & Assessment Authorization</span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-foreground">
            Launch New Assessment
          </h1>
          <p className="text-xs sm:text-sm text-muted-foreground leading-relaxed">
            Specify target applications or networks using plain natural language or upload a scope file.
            ARGUS verifies boundaries against SEC-01 fail-closed guardrails before creating the execution contract.
          </p>
        </div>

        {/* Environment Readiness Badge */}
        <div className="shrink-0 flex items-center gap-2.5 bg-muted/30 border border-border/70 rounded-lg px-3 py-2 text-xs">
          <span
            className={`h-2 w-2 rounded-full ${
              !capabilities
                ? "bg-muted-foreground/50"
                : capabilities.execution_mode === "simulation" || isLiveReady
                ? "bg-emerald-500 animate-pulse"
                : "bg-rose-500"
            }`}
          />
          <div className="text-left font-mono text-[11px]">
            <div className="text-muted-foreground text-[10px]">Environment</div>
            <div className="font-semibold text-foreground">{executionModeLabel}</div>
          </div>
        </div>
      </header>

      {/* Main Single-Page Unified Form */}
      <form onSubmit={handleLaunch} className="space-y-8">
        {/* ========================================================================= */}
        {/* SECTION 1: TARGET DEFINITION & INTAKE                                      */}
        {/* ========================================================================= */}
        <section className="rounded-xl border border-border/80 bg-card shadow-sm overflow-hidden transition-all">
          <div className="border-b border-border/60 bg-muted/15 p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <span className="flex h-7 w-7 items-center justify-center rounded-md bg-primary/10 text-primary text-xs font-mono font-semibold">
                1
              </span>
              <div>
                <h2 className="text-sm font-semibold tracking-tight text-foreground">
                  Target Scope & Authorization Intake
                </h2>
                <p className="text-xs text-muted-foreground">
                  Describe what you want to assess in plain English or upload a scope file.
                </p>
              </div>
            </div>

            {/* Mode Toggle Switch */}
            <div className="flex items-center rounded-lg border border-border/70 bg-background/80 p-0.5 text-xs font-sans shadow-2xs">
              <button
                type="button"
                onClick={() => setIntakeMode("text")}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-all ${
                  intakeMode === "text"
                    ? "bg-muted text-foreground font-semibold shadow-xs"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                Natural Language & Text
              </button>
              <button
                type="button"
                onClick={() => setIntakeMode("file")}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-all ${
                  intakeMode === "file"
                    ? "bg-muted text-foreground font-semibold shadow-xs"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                Upload File
              </button>
            </div>
          </div>

          <div className="p-5 sm:p-6 space-y-4">
            {/* Quick Presets Strip */}
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-medium text-muted-foreground flex items-center gap-1">
                <Wand2 className="h-3 w-3 text-purple-400" />
                Quick presets:
              </span>
              {PRESET_EXAMPLES.map((preset) => (
                <button
                  key={preset.title}
                  type="button"
                  onClick={() => applyPreset(preset)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-border/70 bg-muted/20 px-2.5 py-1 text-[11px] font-medium text-foreground/90 hover:border-border hover:bg-muted/40 transition-colors"
                >
                  <span>{preset.title}</span>
                  <span className="font-mono text-[10px] text-muted-foreground">({preset.badge})</span>
                </button>
              ))}
            </div>

            {/* Hidden File Input */}
            <input
              ref={fileInputRef}
              id="scope-file"
              type="file"
              accept=".txt,.md,.yaml,.yml,.json,.pdf"
              onChange={(event) => {
                const file = event.target.files?.[0];
                if (file) handleFile(file);
              }}
              className="hidden"
            />

            {/* Text Intake Mode */}
            {intakeMode === "text" ? (
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="scope-text" className="text-xs font-medium text-foreground flex items-center gap-1.5">
                    <Globe className="h-3.5 w-3.5 text-sky-400" />
                    Target Description or Structured Document
                  </label>
                  <div className="flex items-center gap-3">
                    <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-muted-foreground hover:text-foreground">
                      <input
                        type="checkbox"
                        checked={useAiAssistant}
                        onChange={(e) => setUseAiAssistant(e.target.checked)}
                        className="h-3.5 w-3.5 rounded border-border"
                      />
                      <span>Live AI Scoping</span>
                    </label>
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={handleInterpretWithAI}
                      disabled={!sourceText.trim() || isParsing}
                      className="h-7 gap-1.5 border border-purple-500/30 bg-purple-500/10 px-2.5 text-[11px] font-medium text-purple-600 hover:bg-purple-500/20 dark:text-purple-400 shadow-2xs"
                      title="Run deep AI model interpretation on this scope"
                    >
                      {isAiInterpreting ? (
                        <>
                          <Loader2 className="h-3 w-3 animate-spin" />
                          <span>Structuring...</span>
                        </>
                      ) : (
                        <>
                          <Sparkles className="h-3 w-3 text-purple-400" />
                          <span>Interpret with AI</span>
                        </>
                      )}
                    </Button>
                  </div>
                </div>

                <div className="relative">
                  <textarea
                    id="scope-text"
                    rows={6}
                    value={sourceText}
                    onChange={(event) => handleTextChange(event.target.value)}
                    placeholder="Describe your assessment target in natural language, or paste raw YAML/JSON.&#10;&#10;Examples:&#10;• http://localhost:8088 — assess my web application and test for security CVEs&#10;• Scan mock-target-lab:8080 and discover all open endpoints&#10;• Network 192.168.1.0/24, focus on ports 80 and 443, exclude port 22"
                    className="custom-scrollbar w-full rounded-lg border border-border/80 bg-background/80 p-3.5 font-mono text-xs leading-relaxed text-foreground placeholder:text-muted-foreground/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  />
                  {sourceText && (
                    <button
                      type="button"
                      onClick={handleClearSource}
                      className="absolute top-2.5 right-2.5 p-1 rounded hover:bg-muted text-muted-foreground hover:text-foreground transition-colors"
                      title="Clear text"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>

                <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                  <span className="flex items-center gap-1.5">
                    <Info className="h-3.5 w-3.5 text-primary/70 shrink-0" />
                    Plain English targets are converted to formal deterministic policy boundaries.
                  </span>
                  {sourceText && (
                    <span className="font-mono text-[10px]">{sourceText.length} characters</span>
                  )}
                </div>
              </div>
            ) : uploadedFile ? (
              /* Uploaded File View */
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-4">
                <div className="flex items-center gap-3 min-w-0">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-emerald-500/15 border border-emerald-500/30">
                    <FileText className="h-5 w-5 text-emerald-500" />
                  </div>
                  <div className="min-w-0 space-y-0.5">
                    <p className="truncate text-xs font-semibold text-foreground">{uploadedFile.name}</p>
                    <p className="text-[11px] text-muted-foreground font-mono">
                      {(uploadedFile.size / 1024).toFixed(1)} KB · Sandboxed file reader
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2.5">
                  <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-muted-foreground hover:text-foreground">
                    <input
                      type="checkbox"
                      checked={useAiAssistant}
                      onChange={(e) => setUseAiAssistant(e.target.checked)}
                      className="h-3.5 w-3.5 rounded border-border"
                    />
                    <span>Live AI Scoping</span>
                  </label>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={handleInterpretWithAI}
                    disabled={isParsing}
                    className="h-7 gap-1.5 border border-purple-500/30 bg-purple-500/10 px-2.5 text-[11px] font-medium text-purple-600 hover:bg-purple-500/20 dark:text-purple-400 shadow-2xs"
                    title="Run deep AI model interpretation on this uploaded file"
                  >
                    {isAiInterpreting ? (
                      <>
                        <Loader2 className="h-3 w-3 animate-spin" />
                        <span>Structuring...</span>
                      </>
                    ) : (
                      <>
                        <Sparkles className="h-3 w-3 text-purple-400" />
                        <span>Interpret with AI</span>
                      </>
                    )}
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={handleClearSource}
                    className="h-8 px-2 text-xs text-muted-foreground hover:text-foreground"
                  >
                    <X className="h-3.5 w-3.5 mr-1" />
                    Remove File
                  </Button>
                </div>
              </div>
            ) : (
              /* Dropzone */
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                onDragOver={(event) => {
                  event.preventDefault();
                  setIsDragOver(true);
                }}
                onDragLeave={() => setIsDragOver(false)}
                onDrop={handleDrop}
                className={`flex w-full flex-col sm:flex-row items-center justify-center gap-4 rounded-xl border border-dashed p-6 sm:p-8 text-center sm:text-left transition-all ${
                  isDragOver
                    ? "border-emerald-500 bg-emerald-500/5"
                    : "border-border/80 bg-muted/10 hover:border-primary/50 hover:bg-muted/20"
                }`}
              >
                <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-border/70 bg-card shadow-xs">
                  <Upload className="h-5 w-5 text-primary" />
                </div>
                <div className="space-y-1">
                  <p className="text-xs sm:text-sm font-semibold text-foreground">
                    Upload or drag & drop scope document
                  </p>
                  <p className="text-xs text-muted-foreground">
                    Accepts text, Markdown, YAML, JSON, or text-layer PDF (maximum 1 MB)
                  </p>
                </div>
                <span className="sm:ml-auto inline-flex items-center gap-1 text-xs font-medium text-primary underline underline-offset-4">
                  Browse files
                </span>
              </button>
            )}
          </div>
        </section>

        {/* ========================================================================= */}
        {/* SECTION 2: VERIFIED SCOPE & BOUNDARY READ-BACK                            */}
        {/* ========================================================================= */}
        <section className="rounded-xl border border-border/80 bg-card shadow-sm overflow-hidden transition-all">
          <div className="border-b border-border/60 bg-muted/15 p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <span className="flex h-7 w-7 items-center justify-center rounded-md bg-emerald-500/10 text-emerald-500 text-xs font-mono font-semibold">
                2
              </span>
              <div>
                <h2 className="text-sm font-semibold tracking-tight text-foreground flex items-center gap-2">
                  <span>Scope Verification & Boundary Read-Back</span>
                  {summary?.policy_engine_verified && (
                    <Badge variant="outline" className="text-[10px] font-mono border-emerald-500/30 text-emerald-500 bg-emerald-500/10">
                      Policy Certified
                    </Badge>
                  )}
                </h2>
                <p className="text-xs text-muted-foreground">
                  Review the deterministic target boundaries and SEC-01 safety rules enforced for this run.
                </p>
              </div>
            </div>

            {/* Read-Back Status Badge */}
            <div className="flex items-center gap-2">
              {isParsing ? (
                <Badge variant="outline" className="gap-1.5 text-[11px] font-mono border-purple-500/30 text-purple-400 bg-purple-500/10">
                  <Loader2 className="h-3 w-3 animate-spin" />
                  <span>Evaluating Scope</span>
                </Badge>
              ) : isScopeValid ? (
                <Badge variant="outline" className="gap-1.5 text-[11px] font-mono border-emerald-500/30 text-emerald-400 bg-emerald-500/10">
                  <CheckCircle2 className="h-3 w-3 text-emerald-500" />
                  <span>Scope Authorized</span>
                </Badge>
              ) : isScopeRejected ? (
                <Badge variant="outline" className="gap-1.5 text-[11px] font-mono border-rose-500/30 text-rose-400 bg-rose-500/10">
                  <AlertCircle className="h-3 w-3 text-rose-500" />
                  <span>Scope Rejected</span>
                </Badge>
              ) : (
                <Badge variant="outline" className="text-[11px] font-mono text-muted-foreground border-border/70">
                  Awaiting Input
                </Badge>
              )}
            </div>
          </div>

          <div className="p-5 sm:p-6 space-y-5">
            {/* Empty State */}
            {!hasSource ? (
              <div className="rounded-xl border border-dashed border-border/70 bg-muted/10 p-8 text-center space-y-2">
                <Radio className="mx-auto h-6 w-6 text-muted-foreground/60 animate-pulse" />
                <p className="text-xs font-medium text-foreground">No Target Scope Defined</p>
                <p className="text-[11px] text-muted-foreground max-w-md mx-auto leading-relaxed">
                  Type your target host above, select one of the presets, or upload a scope document.
                  ARGUS will immediately parse the attack surface and certify execution boundaries.
                </p>
              </div>
            ) : isParsing ? (
              /* Loading State */
              <div className="rounded-xl border border-border/70 bg-muted/15 p-6 flex items-center justify-center gap-3 text-xs text-muted-foreground">
                <Loader2 className="h-4 w-4 animate-spin text-purple-500" />
                <span>
                  {isAiInterpreting
                    ? "AI model is analyzing natural language intent and structuring target boundaries..."
                    : "Parsing scope and validating against SEC-01 safety rules..."}
                </span>
              </div>
            ) : isScopeRejected ? (
              /* Rejected State */
              <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 sm:p-5 space-y-3">
                <div className="flex items-center gap-2 text-rose-500 font-semibold text-xs">
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                  <span>Scope Rejected by Policy Engine</span>
                </div>
                <p className="text-xs text-muted-foreground">
                  The provided scope cannot be authorized under current fail-closed rules:
                </p>
                <ul className="space-y-1.5 text-xs text-rose-300 font-mono pl-5 list-disc">
                  {parseResult?.errors?.map((err, i) => (
                    <li key={i}>{err}</li>
                  ))}
                </ul>
              </div>
            ) : (
              /* Valid Certified State */
              <div className="space-y-5">
                {/* AI Interpretation Highlights Card */}
                {parseResult?.ai_assisted && (
                  <div className="rounded-xl border border-purple-500/30 bg-purple-500/10 p-4 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 font-semibold text-purple-400">
                        <Sparkles className="h-3.5 w-3.5 text-purple-400" />
                        AI Scoping Model Output
                      </span>
                      {parseResult.ai_model && (
                        <Badge variant="outline" className="border-purple-500/30 text-[10px] text-purple-300 font-mono">
                          {parseResult.ai_model}
                        </Badge>
                      )}
                    </div>
                    <p className="text-[11px] text-muted-foreground">
                      Target and scoping parameters successfully extracted from your natural language description.
                    </p>
                    {Array.isArray(parseResult.ai_notes) && parseResult.ai_notes.length > 0 && (
                      <ul className="mt-1 space-y-1 text-[11px] text-foreground/90 font-mono list-disc list-inside">
                        {parseResult.ai_notes.map((note, idx) => (
                          <li key={idx}>{note}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {/* Authorized Target Matrix */}
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-foreground uppercase tracking-wider text-[11px] flex items-center gap-1.5">
                      <Server className="h-3.5 w-3.5 text-sky-400" />
                      Authorized Target Attack Surface
                    </span>
                    <span className="font-mono text-[10px] text-muted-foreground">
                      {hostTable.length} target{hostTable.length === 1 ? "" : "s"} read
                    </span>
                  </div>

                  <div className="overflow-hidden rounded-lg border border-border/70 bg-card/60">
                    <table className="w-full border-collapse text-left text-xs font-mono">
                      <thead className="bg-muted/30 text-muted-foreground text-[10px] uppercase font-sans">
                        <tr>
                          <th className="px-3.5 py-2.5 font-semibold">Authorized Host / IP</th>
                          <th className="px-3.5 py-2.5 font-semibold">Permitted Ports</th>
                          <th className="px-3.5 py-2.5 font-semibold">Source</th>
                          <th className="px-3.5 py-2.5 font-semibold text-right">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/60">
                        {paginatedHostTable.length > 0 ? (
                          paginatedHostTable.map((row, i) => (
                            <tr key={i} className="hover:bg-muted/20 transition-colors">
                              <td className="px-3.5 py-2.5 font-semibold text-foreground">
                                {row.host}
                              </td>
                              <td className="px-3.5 py-2.5 text-foreground/80">
                                {row.ports.length > 0 ? (
                                  <div className="flex flex-wrap gap-1">
                                    {row.ports.map((p) => (
                                      <span
                                        key={p}
                                        className="inline-block px-1.5 py-0.2 bg-muted/40 rounded border border-border/50 text-[10px]"
                                      >
                                        {p}
                                      </span>
                                    ))}
                                  </div>
                                ) : (
                                  <span className="text-muted-foreground text-[11px]">all authorized</span>
                                )}
                              </td>
                              <td className="px-3.5 py-2.5 font-sans text-muted-foreground text-[11px]">
                                {row.source}
                              </td>
                              <td className="px-3.5 py-2.5 text-right font-sans">
                                <Badge variant="outline" className="font-mono text-[9px] border-emerald-500/30 text-emerald-400 bg-emerald-500/10">
                                  Authorized
                                </Badge>
                              </td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={4} className="px-3.5 py-3 font-sans text-muted-foreground text-center">
                              No authorized targets identified.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>

                    {hostTable.length > hostTablePageSize && (
                      <TablePagination
                        currentPage={hostTablePage}
                        totalItems={hostTable.length}
                        pageSize={hostTablePageSize}
                        onPageChange={setHostTablePage}
                        itemName="hosts"
                      />
                    )}
                  </div>
                </div>

                {/* SEC-01 Safety Rules & Boundaries Strip */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  {/* Built-in Safety Rules */}
                  <div className="rounded-lg border border-border/70 bg-muted/10 p-3.5 space-y-2">
                    <div className="flex items-center justify-between text-[11px] font-semibold text-foreground">
                      <span className="flex items-center gap-1.5">
                        <Lock className="h-3 w-3 text-amber-500" />
                        SEC-01 Guardrails Enforced
                      </span>
                      <span className="text-[10px] text-muted-foreground font-mono">Always Denied</span>
                    </div>
                    <div className="space-y-1 font-mono text-[10px] text-muted-foreground">
                      <div className="flex justify-between">
                        <span>169.254.169.254 (Cloud Metadata)</span>
                        <span className="text-rose-400 font-semibold">hard_deny</span>
                      </div>
                      <div className="flex justify-between">
                        <span>Ports 22, 25, 445 (Admin/Sensitive)</span>
                        <span className="text-rose-400 font-semibold">hard_deny</span>
                      </div>
                      <div className="flex justify-between">
                        <span>Ports 3000, 8000, 8080 (Argus Internal)</span>
                        <span className="text-amber-400 font-semibold">self_protect</span>
                      </div>
                    </div>
                    <div className="pt-1.5 border-t border-border/40 text-[10px] text-emerald-400 font-sans">
                      ✓ Localhost & 127.0.0.1 authorizable for pentesting local apps on any other port.
                    </div>
                  </div>

                  {/* Exclusions or Warnings */}
                  <div className="rounded-lg border border-border/70 bg-muted/10 p-3.5 space-y-2">
                    <div className="flex items-center justify-between text-[11px] font-semibold text-foreground">
                      <span className="flex items-center gap-1.5">
                        <ShieldAlert className="h-3 w-3 text-sky-400" />
                        User & Policy Exclusions
                      </span>
                      <span className="text-[10px] text-muted-foreground font-mono">
                        {excludedByScope.length} excluded
                      </span>
                    </div>
                    {excludedByScope.length > 0 ? (
                      <div className="rounded border border-rose-500/20 bg-rose-500/5 p-2 font-mono text-[10px] text-rose-300">
                        {excludedByScope.join(", ")}
                      </div>
                    ) : (
                      <p className="text-[11px] text-muted-foreground leading-relaxed">
                        No additional network exclusions requested. Only targets specified in the matrix above will be probed.
                      </p>
                    )}
                    {notTreatedAsScope.length > 0 && (
                      <div className="pt-1 border-t border-border/40 text-[10px] text-muted-foreground font-sans">
                        <span className="font-semibold text-amber-400">Note:</span> Mentions without authorization markers (e.g. &ldquo;{notTreatedAsScope.slice(0, 2).join(", ")}&rdquo;) were treated as un-authorized notes.
                      </div>
                    )}
                  </div>
                </div>

                {/* Structured Scope Artifacts (Collapsible) */}
                <div className="space-y-2 pt-1 border-t border-border/60">
                  {parseResult?.normalized_yaml && (
                    <details
                      open={showYamlPreview}
                      onToggle={(e) => setShowYamlPreview(e.currentTarget.open)}
                      className="group rounded-lg border border-border/70 bg-muted/10 overflow-hidden text-xs"
                    >
                      <summary className="flex cursor-pointer items-center justify-between px-3.5 py-2.5 font-medium text-foreground hover:bg-muted/20 transition-colors">
                        <span className="flex items-center gap-2 text-[11px]">
                          <FileCode className="h-3.5 w-3.5 text-primary" />
                          <span>Normalized Scope YAML Specification</span>
                        </span>
                        <ChevronDown className="h-3.5 w-3.5 text-muted-foreground transition-transform duration-200 group-open:rotate-180" />
                      </summary>
                      <div className="p-3 border-t border-border/60 bg-background/90 space-y-2">
                        <div className="flex items-center justify-between text-[10px] text-muted-foreground font-mono">
                          <span>Deterministic contract generated by parser</span>
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            onClick={handleCopyYaml}
                            className="h-6 px-2 text-[10px]"
                          >
                            {copiedYaml ? (
                              <span className="flex items-center gap-1 text-emerald-400">
                                <Check className="h-3 w-3" />
                                Copied
                              </span>
                            ) : (
                              <span className="flex items-center gap-1">
                                <Copy className="h-3 w-3" />
                                Copy YAML
                              </span>
                            )}
                          </Button>
                        </div>
                        <pre className="custom-scrollbar max-h-48 overflow-auto rounded bg-muted/30 p-2.5 font-mono text-[10px] leading-relaxed text-foreground/90">
                          {parseResult.normalized_yaml}
                        </pre>
                      </div>
                    </details>
                  )}

                  {parseResult?.scope_hash && (
                    <div className="flex items-center justify-between gap-3 px-3 py-2 rounded-lg border border-border/60 bg-muted/10 text-xs font-mono">
                      <div className="flex items-center gap-2 truncate">
                        <span className="text-[10px] text-muted-foreground uppercase">Scope Digest:</span>
                        <span className="text-[10px] text-foreground truncate select-all">{parseResult.scope_hash}</span>
                      </div>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={handleCopyHash}
                        className="h-6 px-2 text-[10px] shrink-0"
                      >
                        {copiedHash ? (
                          <span className="flex items-center gap-1 text-emerald-400">
                            <Check className="h-3 w-3" />
                            Copied
                          </span>
                        ) : (
                          <span className="flex items-center gap-1">
                            <Copy className="h-3 w-3" />
                            Copy Digest
                          </span>
                        )}
                      </Button>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </section>

        {/* ========================================================================= */}
        {/* SECTION 3: ASSESSMENT STRATEGY & OBJECTIVE                                */}
        {/* ========================================================================= */}
        <section className="rounded-xl border border-border/80 bg-card shadow-sm overflow-hidden transition-all">
          <div className="border-b border-border/60 bg-muted/15 p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <span className="flex h-7 w-7 items-center justify-center rounded-md bg-purple-500/10 text-purple-400 text-xs font-mono font-semibold">
                3
              </span>
              <div>
                <h2 className="text-sm font-semibold tracking-tight text-foreground">
                  Assessment Objective & Strategy
                </h2>
                <p className="text-xs text-muted-foreground">
                  Choose the depth and operational intensity of the penetration testing run.
                </p>
              </div>
            </div>

            <Badge variant="outline" className="font-mono text-[10px] border-border/70 text-muted-foreground">
              {selectedObjective === "autonomous_pentest" ? "Full Exploitation" : "Vulnerability Identification"}
            </Badge>
          </div>

          <div className="p-5 sm:p-6 space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Option A: Vulnerability Identification (Default) */}
              <div
                onClick={() => setSelectedObjective("find_cve")}
                className={`cursor-pointer rounded-xl border p-4 sm:p-5 space-y-3 transition-all duration-150 ${
                  selectedObjective === "find_cve"
                    ? "border-primary bg-primary/5 shadow-xs ring-1 ring-primary/40"
                    : "border-border/70 bg-card hover:border-border hover:bg-muted/10"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <div className="p-2 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">
                      <ShieldCheck className="h-5 w-5" />
                    </div>
                    <div>
                      <h3 className="font-semibold text-xs sm:text-sm text-foreground">
                        Vulnerability Identification
                      </h3>
                      <p className="text-[11px] text-muted-foreground">Safe Recon & CVE Discovery</p>
                    </div>
                  </div>
                  <Badge variant="outline" className="text-[10px] font-mono border-emerald-500/30 text-emerald-400 bg-emerald-500/10">
                    Default · Safe
                  </Badge>
                </div>

                <p className="text-xs text-muted-foreground leading-relaxed">
                  Performs non-destructive service fingerprinting, attack surface topology mapping, and CVE vulnerability identification without active exploitation.
                </p>

                <div className="space-y-1.5 pt-2 border-t border-border/50 text-[11px] text-foreground/80 font-mono">
                  <div className="flex items-center gap-2">
                    <Check className="h-3 w-3 text-emerald-500" />
                    <span>Non-destructive service discovery</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Check className="h-3 w-3 text-emerald-500" />
                    <span>Automated CVE matching & CVSS estimation</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Check className="h-3 w-3 text-emerald-500" />
                    <span>Safe for sensitive environments</span>
                  </div>
                </div>
              </div>

              {/* Option B: Autonomous Penetration Testing (Full Exploit) */}
              <div
                onClick={() => setSelectedObjective("autonomous_pentest")}
                className={`cursor-pointer rounded-xl border p-4 sm:p-5 space-y-3 transition-all duration-150 ${
                  selectedObjective === "autonomous_pentest"
                    ? "border-primary bg-primary/5 shadow-xs ring-1 ring-primary/40"
                    : "border-border/70 bg-card hover:border-border hover:bg-muted/10"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <div className="p-2 rounded-lg bg-purple-500/15 border border-purple-500/30 text-purple-400">
                      <Crosshair className="h-5 w-5" />
                    </div>
                    <div>
                      <h3 className="font-semibold text-xs sm:text-sm text-foreground">
                        Autonomous Penetration Test
                      </h3>
                      <p className="text-[11px] text-muted-foreground">Full Exploit Lifecycle</p>
                    </div>
                  </div>
                  <Badge variant="outline" className="text-[10px] font-mono border-purple-500/30 text-purple-400 bg-purple-500/10">
                    Deep Audit
                  </Badge>
                </div>

                <p className="text-xs text-muted-foreground leading-relaxed">
                  Authorizes autonomous multi-tier exploitation, proof-of-concept verification, and cryptographic evidence anchoring into the Evidence Vault.
                </p>

                <div className="space-y-1.5 pt-2 border-t border-border/50 text-[11px] text-foreground/80 font-mono">
                  <div className="flex items-center gap-2">
                    <Check className="h-3 w-3 text-purple-400" />
                    <span>Multi-vector exploitation with LangGraph</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Check className="h-3 w-3 text-purple-400" />
                    <span>Verified proof & CLI reproducer generation</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Check className="h-3 w-3 text-purple-400" />
                    <span>Evidence Vault SHA-256 attestation</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ========================================================================= */}
        {/* SECTION 4: ADVANCED TUNING & METADATA (COLLAPSIBLE)                        */}
        {/* ========================================================================= */}
        <section className="rounded-xl border border-border/80 bg-card shadow-sm overflow-hidden">
          <button
            type="button"
            onClick={() => setShowAdvancedSettings(!showAdvancedSettings)}
            className="w-full p-4 sm:p-5 flex items-center justify-between text-left hover:bg-muted/15 transition-colors"
          >
            <div className="flex items-center gap-3">
              <span className="flex h-7 w-7 items-center justify-center rounded-md bg-muted/60 text-muted-foreground text-xs font-mono font-semibold">
                <Sliders className="h-3.5 w-3.5" />
              </span>
              <div>
                <h2 className="text-sm font-semibold tracking-tight text-foreground">
                  Assessment Tuning & Metadata
                </h2>
                <p className="text-xs text-muted-foreground">
                  Custom assessment naming, iteration caps, and developer overrides.
                </p>
              </div>
            </div>
            <ChevronDown
              className={`h-4 w-4 text-muted-foreground transition-transform duration-200 ${
                showAdvancedSettings ? "rotate-180" : ""
              }`}
            />
          </button>

          {showAdvancedSettings && (
            <div className="p-5 sm:p-6 border-t border-border/60 bg-muted/10 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="assessment-name" className="mb-1.5 block text-xs font-medium text-foreground">
                    Custom Assessment Name
                  </label>
                  <Input
                    id="assessment-name"
                    type="text"
                    value={assessmentName}
                    onChange={(e) => setAssessmentName(e.target.value)}
                    placeholder="e.g. Q4 Staging Web App Audit"
                    className="h-9 border-border/80 bg-background text-xs"
                  />
                  <p className="mt-1 text-[10px] text-muted-foreground">
                    Optional human-readable label. Auto-generated from target if left blank.
                  </p>
                </div>

                <div>
                  <label htmlFor="max-iterations" className="mb-1.5 block text-xs font-medium text-foreground">
                    Maximum Autonomous Iterations
                  </label>
                  <Input
                    id="max-iterations"
                    type="number"
                    min={1}
                    max={50}
                    value={maxIterations}
                    onChange={(e) => setMaxIterations(Number(e.target.value))}
                    className="h-9 border-border/80 bg-background font-mono text-xs"
                  />
                  <p className="mt-1 text-[10px] text-muted-foreground">
                    Loop limit for autonomous hypothesis formulation (default: 10).
                  </p>
                </div>
              </div>

              {isDevMode && (
                <div className="pt-3 border-t border-border/50 space-y-3">
                  <div className="text-xs font-semibold text-foreground flex items-center gap-1.5">
                    <Terminal className="h-3.5 w-3.5 text-amber-500" />
                    <span>Developer Overrides (Active)</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div>
                      <label htmlFor="dev-target" className="mb-1 block text-[11px] text-muted-foreground">
                        Target Host Override
                      </label>
                      <Input
                        id="dev-target"
                        type="text"
                        value={devTarget}
                        onChange={(e) => setDevTarget(e.target.value)}
                        placeholder="e.g. 127.0.0.1"
                        className="h-8 border-border/80 bg-background font-mono text-xs"
                      />
                    </div>
                    <div>
                      <label htmlFor="dev-ports" className="mb-1 block text-[11px] text-muted-foreground">
                        Ports Override
                      </label>
                      <Input
                        id="dev-ports"
                        type="text"
                        value={devPorts}
                        onChange={(e) => setDevPorts(e.target.value)}
                        placeholder="e.g. 80, 443"
                        className="h-8 border-border/80 bg-background font-mono text-xs"
                      />
                    </div>
                    <div>
                      <label htmlFor="flag-pattern" className="mb-1 block text-[11px] text-muted-foreground">
                        CTF Flag Pattern
                      </label>
                      <Input
                        id="flag-pattern"
                        type="text"
                        value={flagPattern}
                        onChange={(e) => setFlagPattern(e.target.value)}
                        placeholder="e.g. flag{...}"
                        className="h-8 border-border/80 bg-background font-mono text-xs"
                      />
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
        </section>

        {/* ========================================================================= */}
        {/* SECTION 5: CONFIRMATION & LAUNCH BAR                                      */}
        {/* ========================================================================= */}
        <div className="rounded-xl border border-border/80 bg-card p-4 sm:p-5 shadow-sm space-y-3">
          {submitError && (
            <div
              ref={submitErrorRef}
              className="flex items-start gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300"
            >
              <AlertCircle className="h-4 w-4 text-rose-500 shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold text-rose-400">Confirmation Blocked</p>
                <p className="mt-0.5 leading-relaxed">{submitError}</p>
              </div>
            </div>
          )}

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
                <span
                  className={`h-2 w-2 rounded-full ${
                    canConfirm ? "bg-emerald-500 animate-pulse" : "bg-muted-foreground/50"
                  }`}
                />
                <span>
                  {canConfirm
                    ? "Ready to Launch Assessment"
                    : isScopeRejected
                    ? "Scope Rejected — Resolve Errors Above"
                    : isParsing
                    ? "Validating Scope..."
                    : "Define Scope Above to Unlock Launch"}
                </span>
              </div>
              <p className="text-[11px] text-muted-foreground font-mono">
                {isScopeValid
                  ? `Target: ${summary?.authorized_targets?.[0] || "Authorized Host"} · Mode: ${selectedObjective}`
                  : "Zero out-of-scope packet guarantee enforced."}
              </p>
            </div>

            <div className="flex items-center gap-3">
              {hasSource && (
                <Button
                  type="button"
                  variant="ghost"
                  size="default"
                  onClick={handleClearSource}
                  className="text-muted-foreground hover:text-foreground text-xs"
                >
                  Clear Form
                </Button>
              )}
              <Button
                type="submit"
                disabled={isSubmitting || !canConfirm}
                size="lg"
                className="bg-emerald-600 hover:bg-emerald-700 text-white font-medium gap-2 shadow-sm min-w-[200px]"
              >
                {isSubmitting ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    <span>Initializing Engine...</span>
                  </>
                ) : (
                  <>
                    <Rocket className="h-4 w-4" />
                    <span>Authorize & Launch</span>
                  </>
                )}
              </Button>
            </div>
          </div>
        </div>
      </form>
    </div>
  );
}
