import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { FlatCompat } from "@eslint/eslintrc";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const compat = new FlatCompat({
  baseDirectory: __dirname,
});

const eslintConfig = [
  ...compat.extends("next/core-web-vitals", "next/typescript"),
  {
    rules: {
      // Authenticated PDF page PNGs are loaded via Bearer-authorized fetch() into
      // ephemeral browser-memory blob: URLs and must never pass through /_next/image.
      "@next/next/no-img-element": "off",
    },
  },
];

export default eslintConfig;
