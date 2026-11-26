"use client";

import { useState, useEffect, useRef, useCallback } from "react";
import { AssessmentDetail, AssessmentEvent } from "./types";
import { getAssessment } from "./api";
import {
  ASSESSMENT_EVENT_NAMES,
  RESUMABLE_FAILURE_CODES,
  STREAM_END_EVENTS,
} from "./assessmentEvents";

export type ConnectionStatus =
  | "CONNECTING"
  | "LIVE"
  | "PAUSED"
  | "COMPLETED"
  | "DISCONNECTED";

/**
 * How often we poll the assessment record as a safety net. This is what
 * detects a run that was resumed outside this tab (or restarted by the durable
 * worker) and re-opens the SSE connection.
 */
const STATUS_POLL_INTERVAL_MS = 5000;

export function useAssessmentStream(assessmentId: string | null) {
  const [assessment, setAssessment] = useState<AssessmentDetail | null>(null);
  const [events, setEvents] = useState<AssessmentEvent[]>([]);
  const [connectionStatus, setConnectionStatus] =
    useState<ConnectionStatus>("CONNECTING");
  const [isReplaying, setIsReplaying] = useState(false);
  const [replayCount, setReplayCount] = useState(0);

  const eventSourceRef = useRef<EventSource | null>(null);
  const lastEventIdRef = useRef<number>(0);
  const terminalRef = useRef<boolean>(false);
  const seenIdsRef = useRef<Set<number>>(new Set());
  const refreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [epoch, setEpoch] = useState(0);

  const reconnect = useCallback(() => {
    setEpoch((value) => value + 1);
  }, []);

  const refresh = useCallback(async () => {
    if (!assessmentId) return;
    try {
      const data = await getAssessment(assessmentId);
      setAssessment(data);
      if (data.is_terminal) {
        terminalRef.current = true;
        setConnectionStatus("COMPLETED");
      } else {
        // The run was resumed (possibly from another tab): re-open the stream.
        if (terminalRef.current) {
          terminalRef.current = false;
          setEpoch((value) => value + 1);
        }
        if (data.status === "PAUSED") {
          setConnectionStatus("PAUSED");
        } else {
          setConnectionStatus((prev) => (prev === "DISCONNECTED" ? "LIVE" : prev));
        }
      }
    } catch (err) {
      console.error("Failed to poll assessment state", err);
    }
  }, [assessmentId]);

  // Coalesce the many per-event refreshes that happen when the SSE endpoint
  // replays a backlog of events in one burst.
  const scheduleRefresh = useCallback(() => {
    if (refreshTimerRef.current) return;
    refreshTimerRef.current = setTimeout(() => {
      refreshTimerRef.current = null;
      void refresh();
    }, 200);
  }, [refresh]);

  const closeConnection = useCallback(() => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
  }, []);

  // Reset per-assessment state only when navigating to a different run.
  useEffect(() => {
    setAssessment(null);
    setEvents([]);
    seenIdsRef.current = new Set();
    lastEventIdRef.current = 0;
    terminalRef.current = false;
    setIsReplaying(false);
    setReplayCount(0);
    setConnectionStatus("CONNECTING");
    void refresh();
  }, [assessmentId, refresh]);

  // Safety-net poll of the assessment record. This keeps the UI in sync if the
  // SSE connection dies silently (proxy timeout, server restart) and detects a
  // run that was resumed outside this tab or re-queued by the durable worker,
  // re-opening the stream through `refresh()`.
  const isTerminal = assessment?.is_terminal ?? false;
  const resumableFailure =
    Boolean(assessment?.failure_code) &&
    RESUMABLE_FAILURE_CODES.has(assessment?.failure_code ?? "");
  const shouldPoll =
    Boolean(assessmentId) && (!isTerminal || resumableFailure);

  useEffect(() => {
    if (!shouldPoll) return;
    const timer = setInterval(() => {
      void refresh();
    }, STATUS_POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [shouldPoll, refresh]);

  useEffect(() => {
    if (!assessmentId) return;

    closeConnection();
    const cursor = lastEventIdRef.current;
    const url = `/api/v1/assessments/${assessmentId}/events${
      cursor > 0 ? `?last_event_id=${cursor}` : ""
    }`;
    const es = new EventSource(url);
    eventSourceRef.current = es;

    const handleEvent = (e: MessageEvent, eventType: string) => {
      let payload: Record<string, unknown> = {};
      try {
        payload = e.data ? JSON.parse(e.data) : {};
      } catch {
        return;
      }

      if (eventType === "replay_started") {
        setIsReplaying(true);
        setReplayCount(
          typeof payload.count === "number" ? payload.count : Number(payload.count) || 0,
        );
        return;
      }
      if (eventType === "replay_complete") {
        setIsReplaying(false);
        setReplayCount(0);
        scheduleRefresh();
        return;
      }

      const parsedId = e.lastEventId ? parseInt(e.lastEventId, 10) : NaN;
      const payloadId =
        typeof payload.event_id === "number" ? payload.event_id : NaN;
      const id = Number.isFinite(parsedId)
        ? parsedId
        : Number.isFinite(payloadId)
          ? payloadId
          : Date.now();

      if (Number.isFinite(parsedId)) {
        lastEventIdRef.current = parsedId;
      }

      if (seenIdsRef.current.has(id)) return;
      seenIdsRef.current.add(id);

      const evt: AssessmentEvent = {
        id,
        eventType,
        node: (payload.node as string) || undefined,
        data: payload,
        timestamp:
          typeof payload.timestamp === "string"
            ? payload.timestamp
            : new Date().toISOString(),
      };

      setEvents((prev) => [...prev, evt].sort((a, b) => a.id - b.id));

      if (eventType === "langfuse_trace_linked") {
        setAssessment((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            langfuse_trace_id: (payload.langfuse_trace_id as string) || prev.langfuse_trace_id,
            langfuse_session_id: (payload.langfuse_session_id as string) || prev.langfuse_session_id,
            langfuse_url: (payload.langfuse_url as string) || prev.langfuse_url,
          };
        });
      }

      if (STREAM_END_EVENTS.has(eventType)) {
        terminalRef.current = true;
        setIsReplaying(false);
        setConnectionStatus("COMPLETED");
        closeConnection();
        void refresh();
        return;
      }

      if (eventType === "assessment_paused") {
        setConnectionStatus("PAUSED");
      }

      scheduleRefresh();
    };

    es.onopen = () => {
      if (terminalRef.current) return;
      setConnectionStatus((prev) => (prev === "PAUSED" ? prev : "LIVE"));
    };

    ASSESSMENT_EVENT_NAMES.forEach((name) => {
      es.addEventListener(name, (e) => handleEvent(e as MessageEvent, name));
    });

    es.onerror = () => {
      // A terminal assessment closes the stream by design. Otherwise let the
      // browser reconnect automatically; transient proxy errors must not
      // permanently kill live telemetry while a run keeps executing server-side.
      if (terminalRef.current) {
        closeConnection();
        setConnectionStatus("COMPLETED");
        return;
      }
      if (es.readyState === EventSource.CLOSED) {
        setConnectionStatus((prev) =>
          prev === "PAUSED" ? prev : "DISCONNECTED",
        );
        void refresh();
      } else {
        setConnectionStatus((prev) =>
          prev === "PAUSED" ? prev : "CONNECTING",
        );
      }
    };

    return () => {
      if (refreshTimerRef.current) {
        clearTimeout(refreshTimerRef.current);
        refreshTimerRef.current = null;
      }
      closeConnection();
    };
  }, [assessmentId, epoch, refresh, scheduleRefresh, closeConnection]);

  return {
    assessment,
    events,
    connectionStatus,
    isReplaying,
    replayCount,
    refresh,
    reconnect,
  };
}
