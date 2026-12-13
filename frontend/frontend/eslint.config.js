import next from "@next/eslint-plugin-next";
import reactHooks from "eslint-plugin-react-hooks";

const eslintConfig = [
  next.configs.next,
  {
    files: ["**/*.{js,jsx,ts,tsx}"],
    plugins: {
      "react-hooks": reactHooks,
    },
    rules: {
      // Fixes react-hooks/exhaustive-deps errors by ensuring the rule is active
      "react-hooks/exhaustive-deps": "error",
      // Allow console.log in test files for debugging convenience (Item 2, 6 warnings)
      "no-console": ["warn", { allow: ["warn", "error"] }],
    },
  },
];

export default eslintConfig;
