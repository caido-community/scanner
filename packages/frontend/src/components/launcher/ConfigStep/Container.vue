<script setup lang="ts">
import InputNumber from "primevue/inputnumber";
import InputText from "primevue/inputtext";
import SelectButton from "primevue/selectbutton";

import { ScopeSelector } from "./ScopeSelector";
import { useForm } from "./useForm";

const {
  form,
  aggressivityOptions,
  severityOptions,
  scopeOptions,
  readableTimeout,
} = useForm();
</script>

<template>
  <div class="w-full flex flex-col gap-6 py-3">
    <div class="flex flex-col gap-2">
      <div>
        <label class="block text-caption font-medium text-fg-default"
          >Title</label
        >
        <small class="block text-caption text-fg-muted">
          Enter a descriptive title for your scan
        </small>
      </div>
      <InputText
        v-model="form.title"
        placeholder="Enter a descriptive title for your scan"
        class="w-full"
      />
    </div>

    <div
      class="grid grid-cols-[minmax(0,1.5fr)_minmax(0,2fr)_minmax(0,1fr)] gap-6"
    >
      <div class="flex flex-col gap-2 min-w-0">
        <div>
          <label class="block text-caption font-medium text-fg-default">
            Aggressivity
          </label>
          <small class="block text-caption text-fg-muted">
            Level of aggressiveness for the scan
          </small>
        </div>
        <SelectButton
          v-model="form.config.aggressivity"
          :options="aggressivityOptions"
          :allow-empty="false"
          option-label="label"
          option-value="value"
          :pt="{
            root: {
              style:
                'width: fit-content; border-color: var(--color-line-subtle)',
            },
          }"
        />
      </div>

      <div class="flex flex-col gap-2">
        <div>
          <label class="block text-caption font-medium text-fg-default">
            Severities
          </label>
          <small class="block text-caption text-fg-muted">
            Select the severities to report
          </small>
        </div>
        <SelectButton
          v-model="form.config.severities"
          :options="severityOptions"
          option-label="label"
          option-value="value"
          multiple
          :pt="{
            root: {
              style:
                'width: fit-content; border-color: var(--color-line-subtle)',
            },
          }"
        />
      </div>

      <div class="flex flex-col gap-2">
        <div>
          <label class="block text-caption font-medium text-fg-default">
            Scope
          </label>
          <small class="block text-caption text-fg-muted">
            Filter scan targets by selected scopes
          </small>
        </div>
        <ScopeSelector
          v-model="form.config.scopeIDs"
          :options="scopeOptions"
          placeholder="No scope filter"
          class="w-full"
        />
      </div>

      <div class="flex flex-col gap-2">
        <div>
          <label class="block text-caption font-medium text-fg-default">
            Checks Concurrency
          </label>
          <small class="block text-caption text-fg-muted">
            Number of checks to run simultaneously
          </small>
        </div>
        <InputNumber
          v-model="form.config.concurrentChecks"
          :min="1"
          :max="100"
          class="w-full"
        />
      </div>

      <div class="flex flex-col gap-2">
        <div>
          <label class="block text-caption font-medium text-fg-default">
            Requests Concurrency
          </label>
          <small class="block text-caption text-fg-muted">
            Number of requests to send simultaneously
          </small>
        </div>
        <InputNumber
          v-model="form.config.concurrentRequests"
          :min="1"
          :max="100"
          class="w-full"
        />
      </div>

      <div class="flex flex-col gap-2">
        <div>
          <label class="block text-caption font-medium text-fg-default">
            Requests Delay (ms)
          </label>
          <small class="block text-caption text-fg-muted">
            Delay between requests
          </small>
        </div>
        <InputNumber
          v-model="form.config.requestsDelayMs"
          :min="0"
          class="w-full"
        />
      </div>

      <div class="flex flex-col gap-2">
        <div>
          <label
            class="flex items-center gap-1 text-caption font-medium text-fg-default"
          >
            Scan Timeout (seconds)
            <span
              v-if="readableTimeout"
              class="text-fg-muted text-caption font-regular"
            >
              ({{ readableTimeout }})
            </span>
          </label>
          <small class="block text-caption text-fg-muted">
            Maximum time to wait for scan to finish
          </small>
        </div>
        <InputNumber
          :model-value="form.config.scanTimeout"
          :min="1"
          placeholder="600"
          class="w-full"
          @input="form.config.scanTimeout = Number($event.value)"
        />
      </div>

      <div class="flex flex-col gap-2">
        <div>
          <label class="block text-caption font-medium text-fg-default">
            Request Timeout (seconds)
          </label>
          <small class="block text-caption text-fg-muted">
            Maximum time to wait for a single HTTP request
          </small>
        </div>
        <InputNumber
          v-model="form.config.requestTimeout"
          :min="1"
          placeholder="120"
          class="w-full"
        />
      </div>

      <div class="flex flex-col gap-2">
        <div>
          <label class="block text-caption font-medium text-fg-default">
            Targets Concurrency
          </label>
          <small class="block text-caption text-fg-muted">
            Number of targets to scan simultaneously
          </small>
        </div>
        <InputNumber
          v-model="form.config.concurrentTargets"
          :min="1"
          :max="100"
          class="w-full"
        />
      </div>
    </div>
  </div>
</template>
