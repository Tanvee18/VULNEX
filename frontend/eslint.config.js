import nextConfig from "eslint-config-next";
import reactHooks from "eslint-plugin-react-hooks";

export default [
  ...nextConfig,
  {
    files: ["**/*.{js,jsx,ts,tsx}"],
    plugins: {
      "react-hooks": reactHooks,
    },
    rules: {
      "react-hooks/exhaustive-deps": "warn",
      "react-hooks/set-state-in-effect": "warn",
      "no-console": ["warn", { allow: ["warn", "error"] }],
    },
  },
];
