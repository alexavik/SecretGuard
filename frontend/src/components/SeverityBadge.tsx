import React from "react";
import type { Confidence, Severity } from "../types/api";
import { CONFIDENCE_META, SEVERITY_META } from "../utils/format";

export const SeverityBadge: React.FC<{ severity: Severity; compact?: boolean }> = ({
  severity,
  compact = false,
}) => {
  const meta = SEVERITY_META[severity] ?? SEVERITY_META.informational;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide uppercase ${meta.badge}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dot}`} />
      {compact ? meta.label[0] : meta.label}
    </span>
  );
};

export const ConfidenceLabel: React.FC<{
  confidence: Confidence;
  score?: number;
}> = ({ confidence, score }) => {
  const meta = CONFIDENCE_META[confidence] ?? CONFIDENCE_META.medium;
  return (
    <span className={`text-xs font-medium ${meta.tone}`}>
      {meta.label}
      {score !== undefined ? ` (${score}%)` : ""}
    </span>
  );
};
