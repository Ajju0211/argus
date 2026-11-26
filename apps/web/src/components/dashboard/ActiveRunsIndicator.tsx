"use client";

import Link from "next/link";
import { AssessmentDetail } from "@/lib/types";

interface ActiveRunsIndicatorProps {
  assessments: AssessmentDetail[];
}

/**
 * Always-visible background execution indicator for the Command Center.
 * Makes it obvious that assessments keep running while the operator is on
 * other pages.
 */
export function ActiveRunsIndicator({ assessments }: ActiveRunsIndicatorProps) {
  const running = assessments.filter((a) => a.status === "RUNNING");
  const queued = assessments.filter((a) => a.status === "QUEUED");
  const paused = assessments.filter((a) => a.status === "PAUSED");
  const total = running.length + queued.length;

  if (total === 0) return null;

  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] font-mono">
      <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse" />
      <span className="font-semibold text-emerald-500">
        {running.length} running
      </span>
      {queued.length > 0 && (
        <span className="text-muted-foreground">· {queued.length} queued</span>
      )}
      {paused.length > 0 && (
        <span className="text-muted-foreground">· {paused.length} paused</span>
      )}
      <span className="flex items-center gap-1.5">
        {[...running, ...queued].slice(0, 3).map((item) => (
          <Link
            key={item.id}
            href={`/assessments/${item.id}`}
            className="text-muted-foreground hover:text-foreground underline decoration-dotted transition-colors max-w-[11rem] truncate"
          >
            {item.name?.replace(/^Assessment-/, "") || item.id.slice(-6)}
          </Link>
        ))}
      </span>
    </div>
  );
}
