import {
  defaultConfig,
  designPlugin,
  designRules,
} from "@caido/eslint-config";

export default [
  {
    ignores: ["**/__generated__.*"],
  },
  ...defaultConfig({
    compat: false,
  }),
  {
    files: ["packages/frontend/src/**/*.{ts,vue}"],
    plugins: { design: designPlugin },
    rules: designRules,
  },
];
