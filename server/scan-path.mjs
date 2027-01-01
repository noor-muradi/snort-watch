import path from "node:path";

function createPathError(message) {
  const error = new Error(message);
  error.status = 400;
  return error;
}

export function normalizeScanPath(value) {
  if (value === "") return ".";
  if (
    typeof value !== "string" ||
    value.length > 4096 ||
    value.includes("\0") ||
    value.includes("\r") ||
    value.includes("\n") ||
    value.includes("\\") ||
    value.startsWith("/")
  ) {
    throw createPathError("Provide a relative path inside the configured scan root.");
  }
  if (value.split("/").includes("..")) {
    throw createPathError("Scan paths cannot traverse outside the configured scan root.");
  }

  const normalized = path.posix.normalize(value);
  if (normalized === ".." || normalized.startsWith("../")) {
    throw createPathError("Scan paths cannot traverse outside the configured scan root.");
  }
  return normalized;
}
