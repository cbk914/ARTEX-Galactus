"use client";

import { useEffect, useRef, useState } from "react";

import { OctagonAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { TrapTrip } from "@/lib/types";

// The trap circuit breaker puts every command of the task on operator approval
// once an agent reports a trap or an implicit-execution rule matches. Without
// this banner the operator only sees approvals pile up.
export function TrapBreakerBanner({ taskId }: { taskId: string }) {
  const [trip, setTrip] = useState<TrapTrip | null>(null);
  const [busy, setBusy] = useState(false);
  const loadedTaskID = useRef<string | null>(null);

  useEffect(() => {
    let live = true;
    if (loadedTaskID.current !== taskId) {
      loadedTaskID.current = taskId;
      setTrip(null);
    }
    const load = () => {
      api
        .trapBreaker(taskId)
        .then((result) => {
          if (live) setTrip(result.tripped && result.trip ? result.trip : null);
        })
        .catch(() => undefined);
    };
    void load();
    const stop = setVisibleInterval(load, 10_000);
    return () => {
      live = false;
      stop();
    };
  }, [taskId]);

  if (!trip) return null;

  const reset = async () => {
    setBusy(true);
    try {
      await api.resetTrapBreaker(taskId);
      setTrip(null);
      toast.success(t("Breaker reset. The task's commands run under the ordinary rules again."));
    } catch {
      toast.error(t("Failed to reset the breaker."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      role="alert"
      className="fade-in slide-in-from-top-1 flex shrink-0 animate-in flex-wrap items-center gap-x-2 gap-y-1 border-red-500/40 border-b bg-red-500/10 px-4 py-1.5 text-red-900 text-xs duration-200 dark:text-red-200"
    >
      <OctagonAlertIcon className="size-3.5 shrink-0" />
      <span className="font-semibold">{t("Trap circuit breaker tripped")}</span>
      <span>{t("Every command of this task waits for your approval until you reset the breaker.")}</span>
      <span className="min-w-0 break-words font-mono">
        {trip.agent ? `${trip.agent}: ` : ""}
        {trip.reason}
      </span>
      <Button size="xs" variant="outline" disabled={busy} onClick={() => void reset()}>
        {t("Reset breaker")}
      </Button>
    </div>
  );
}
