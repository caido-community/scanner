<script setup lang="ts">
import { type Finding, Severity } from "shared";
import { computed } from "vue";

const { findings } = defineProps<{
  findings: Finding[];
}>();

const findingsBySeverity = computed(() => {
  const counts = {
    [Severity.CRITICAL]: 0,
    [Severity.HIGH]: 0,
    [Severity.MEDIUM]: 0,
    [Severity.LOW]: 0,
    [Severity.INFO]: 0,
  };

  findings.forEach((finding) => {
    counts[finding.severity]++;
  });

  return counts;
});

const severityOrder = [
  Severity.CRITICAL,
  Severity.HIGH,
  Severity.MEDIUM,
  Severity.LOW,
  Severity.INFO,
];

const getSeverityBadgeColor = (severity: string) => {
  switch (severity) {
    case Severity.CRITICAL:
      return "bg-surface-danger text-fg-danger border-line-danger";
    case Severity.HIGH:
      return "bg-surface-warn text-fg-warn border-line-warn";
    case Severity.MEDIUM:
      return "bg-surface-secondary text-fg-secondary border-line-secondary";
    case Severity.LOW:
      return "bg-surface-info text-fg-info border-line-info";
    case Severity.INFO:
      return "bg-surface-raised text-fg-muted border-line-default";
    default:
      return "bg-surface-raised text-fg-muted border-line-default";
  }
};
</script>

<template>
  <div class="flex flex-wrap gap-2">
    <div
      v-for="severity in severityOrder"
      v-show="findingsBySeverity[severity] > 0"
      :key="severity"
      :class="[
        'px-2 py-1 rounded border text-caption font-medium',
        getSeverityBadgeColor(severity),
      ]"
    >
      {{ severity.charAt(0).toUpperCase() + severity.slice(1).toLowerCase() }}:
      {{ findingsBySeverity[severity] }}
    </div>
    <div
      v-if="Object.values(findingsBySeverity).every((count) => count === 0)"
      class="py-1 rounded text-caption text-fg-muted italic h-5.75 flex items-center"
    >
      No findings found
    </div>
  </div>
</template>
