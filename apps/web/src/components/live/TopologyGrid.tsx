"use client";

import { Server, Globe, Shield, Terminal, Radio } from "lucide-react";
import { AssessmentDetail } from "@/lib/types";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";

interface TopologyGridProps {
  assessment: AssessmentDetail;
}

export function TopologyGrid({ assessment }: TopologyGridProps) {
  const assets = Array.isArray(assessment.discovered_assets) ? assessment.discovered_assets : [];
  const services = Array.isArray(assessment.discovered_services) ? assessment.discovered_services : [];

  const getPortBadgeColor = (port: number, serviceName?: string) => {
    const s = (serviceName || "").toLowerCase();
    if (port === 443 || port === 8443 || s === "https") {
      return "border-emerald-500/30 text-emerald-400 bg-emerald-500/5";
    }
    if (port === 80 || port === 8080 || port === 8088 || s === "http") {
      return "border-sky-500/30 text-sky-400 bg-sky-500/5";
    }
    if (port === 22 || s === "ssh") {
      return "border-amber-500/30 text-amber-400 bg-amber-500/5";
    }
    return "border-border/70 text-foreground/80 bg-muted/30";
  };

  return (
    <Card className="border-border/80 bg-card shadow-sm overflow-hidden">
      <CardHeader className="border-b border-border/60 py-3.5 px-4 sm:px-5 flex flex-row items-center justify-between bg-muted/20">
        <div className="flex items-center gap-2">
          <Globe className="h-4 w-4 text-sky-400" />
          <CardTitle className="text-xs font-semibold tracking-tight text-foreground uppercase">
            Attack Surface Topology
          </CardTitle>
        </div>
        <Badge variant="outline" className="font-mono text-[10px] text-muted-foreground border-border/60">
          {assets.length} Host{assets.length === 1 ? "" : "s"} · {services.length} Service{services.length === 1 ? "" : "s"}
        </Badge>
      </CardHeader>

      <CardContent className="p-4 sm:p-5 space-y-4">
        {/* Discovered Target Hosts */}
        <div>
          <div className="text-[11px] font-semibold text-muted-foreground uppercase tracking-wider mb-2 flex items-center justify-between">
            <span>Authorized Discovered Hosts</span>
            <span className="font-mono text-[10px] font-normal">{assets.length} active</span>
          </div>

          <div className="flex flex-wrap gap-2">
            {assets.length === 0 ? (
              <div className="flex items-center gap-2 text-xs text-muted-foreground p-3 rounded-lg border border-dashed border-border/70 bg-muted/10 w-full">
                <Radio className="h-3.5 w-3.5 animate-pulse text-sky-400" />
                <span>Reconnaissance scanning in progress...</span>
              </div>
            ) : (
              assets.map((asset, i) => (
                <div
                  key={i}
                  className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border border-border/70 bg-background/80 text-xs font-mono font-medium shadow-2xs hover:border-border transition-colors"
                >
                  <Server className="h-3.5 w-3.5 text-sky-400 shrink-0" />
                  <span className="text-foreground tracking-tight">{asset}</span>
                  <Badge variant="outline" className="font-mono text-[9px] px-1 py-0 border-emerald-500/30 text-emerald-500 bg-emerald-500/5">
                    Authorized
                  </Badge>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Discovered Open Services & Ports */}
        <div>
          <div className="text-[11px] font-semibold text-muted-foreground uppercase tracking-wider mb-2 flex items-center justify-between">
            <span>Open Services & Attack Vectors</span>
            <span className="font-mono text-[10px] font-normal">{services.length} mapped</span>
          </div>

          <div className="space-y-2">
            {services.length === 0 ? (
              <div className="rounded-lg border border-border/60 bg-muted/10 p-4 text-center text-xs text-muted-foreground font-mono">
                No open services discovered yet. Network enumeration underway.
              </div>
            ) : (
              services.map((svc, i) => {
                const portColor = getPortBadgeColor(svc.port, svc.service);
                return (
                  <div
                    key={i}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 rounded-lg border border-border/70 bg-card/60 p-3 text-xs font-mono hover:border-border transition-colors"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      {svc.host && (
                        <span className="text-[11px] font-medium text-foreground/90 bg-muted/40 px-2 py-0.5 rounded border border-border/50 truncate">
                          {svc.host}
                        </span>
                      )}
                      <span className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${portColor}`}>
                        Port {svc.port}
                      </span>
                      <span className="text-foreground font-semibold font-sans truncate">
                        {svc.service || svc.product || "unknown"}
                      </span>
                      {svc.protocol && (
                        <span className="text-[10px] text-muted-foreground/60 uppercase">
                          {svc.protocol}
                        </span>
                      )}
                    </div>

                    <div className="flex items-center gap-2 text-[11px] text-muted-foreground shrink-0 pl-1 sm:pl-0">
                      {svc.product && <span className="text-foreground/80">{svc.product}</span>}
                      {svc.version && <span className="font-normal text-muted-foreground">{svc.version}</span>}
                      {!svc.product && !svc.version && <span className="opacity-50">banner unavailable</span>}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
