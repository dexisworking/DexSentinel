import fs from "fs";
import path from "path";

/**
 * Monorepo / deployment build version (single source: `version.txt`, mirrored in package.json).
 * Feature-specific surfaces (e.g. DexForensics lab) may expose an additional semantic version in their module.
 */
export function getProjectVersion(): string {
  try {
    const filePath = path.join(process.cwd(), "version.txt");
    const content = fs.readFileSync(filePath, "utf8");
    return content.trim();
  } catch {
    return "0.1.0";
  }
}
