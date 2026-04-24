const requiredServerEnv = [
  "SUPABASE_URL",
  "SUPABASE_SERVICE_ROLE_KEY",
  "SUPABASE_ANON_KEY",
] as const;

type RequiredServerEnv = (typeof requiredServerEnv)[number];

export function getServerEnv(key: RequiredServerEnv): string {
  const value = process.env[key];
  if (!value) {
    console.warn(`[CMS Warning] Missing environment variable: ${key}`);
    return "";
  }
  return value;
}

export function getOptionalEnv(key: string, fallback = ""): string {
  const value = process.env[key];
  return value && value.length > 0 ? value : fallback;
}

export function hasCmsEnv(): boolean {
  return requiredServerEnv.every((key) => !!process.env[key]);
}
