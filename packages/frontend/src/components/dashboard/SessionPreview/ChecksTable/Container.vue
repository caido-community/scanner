<script setup lang="ts">
import { type Session } from "shared";
import { toRef } from "vue";
import { DynamicScroller, DynamicScrollerItem } from "vue-virtual-scroller";

import { useTable } from "./useTable";

import FindingsBySeverity from "@/components/common/FindingsBySeverity.vue";

const { session } = defineProps<{
  session: Session;
}>();

const { checksHistory } = useTable(toRef(() => session));

const columnWidths = {
  targetID: "10%",
  check: "30%",
  requests: "10%",
  findings: "30%",
  status: "20%",
} as const;
</script>

<template>
  <div class="flex-1 min-h-0 flex flex-col">
    <div class="overflow-y-scroll [scrollbar-gutter:stable]">
      <table class="w-full border-spacing-0 border-separate table-fixed">
        <thead class="bg-surface-page">
          <tr class="text-fg-default">
            <th
              class="font-regular text-left border-y-2 border-x-0 border-solid border-surface-page py-1.25 px-2"
              :style="{ width: columnWidths.targetID }"
            >
              Target ID
            </th>
            <th
              class="font-regular text-left border-y-2 border-x-0 border-solid border-surface-page py-1.25 px-2"
              :style="{ width: columnWidths.check }"
            >
              Check
            </th>
            <th
              class="font-regular text-left border-y-2 border-x-0 border-solid border-surface-page py-1.25 px-2"
              :style="{ width: columnWidths.requests }"
            >
              Requests
            </th>
            <th
              class="font-regular text-left border-y-2 border-x-0 border-solid border-surface-page py-1.25 px-2"
              :style="{ width: columnWidths.findings }"
            >
              Findings
            </th>
            <th
              class="font-regular text-left border-y-2 border-x-0 border-solid border-surface-page py-1.25 px-2"
              :style="{ width: columnWidths.status }"
            >
              Status
            </th>
          </tr>
        </thead>
      </table>
    </div>

    <div
      v-if="checksHistory.length === 0"
      class="flex-1 min-h-0 flex items-center justify-center text-fg-muted"
    >
      No checks yet
    </div>

    <DynamicScroller
      v-else
      class="flex-1 overflow-auto [scrollbar-gutter:stable]"
      :items="checksHistory"
      :min-item-size="38"
      key-field="id"
    >
      <template #default="{ item, index, active }">
        <DynamicScrollerItem
          :item="item"
          :active="active"
          :size-dependencies="[item.findings.length, item.status]"
        >
          <table class="w-full border-spacing-0 border-separate table-fixed">
            <tbody>
              <tr
                :class="
                  index % 2 === 0 ? 'bg-surface-raised' : 'bg-surface-page'
                "
              >
                <td
                  class="text-left border-0 py-1.25 px-2 align-middle"
                  :style="{ width: columnWidths.targetID }"
                >
                  <div class="text-caption font-mono truncate">
                    {{ item.targetID }}
                  </div>
                </td>
                <td
                  class="text-left border-0 py-1.25 px-2 align-middle"
                  :style="{ width: columnWidths.check }"
                >
                  <div class="text-caption truncate">{{ item.name }}</div>
                </td>
                <td
                  class="text-left border-0 py-1.25 px-2 align-middle"
                  :style="{ width: columnWidths.requests }"
                >
                  <div class="text-caption font-mono">
                    {{ item.requestsSent }}
                  </div>
                </td>
                <td
                  class="text-left border-0 py-1.25 px-2 align-middle"
                  :style="{ width: columnWidths.findings }"
                >
                  <FindingsBySeverity :findings="item.findings" />
                </td>
                <td
                  class="text-left border-0 py-1.25 px-2 align-middle"
                  :style="{ width: columnWidths.status }"
                >
                  <div class="text-caption">
                    <span
                      :class="{ 'scanner-shimmer': item.status === 'Running' }"
                    >
                      {{ item.status }}
                    </span>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </DynamicScrollerItem>
      </template>
    </DynamicScroller>
  </div>
</template>
