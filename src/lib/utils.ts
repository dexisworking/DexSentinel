import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/**
 * Safely formats a number using toLocaleString.
 * Prevents crashes if the input is undefined, null, or NaN.
 */
export function formatNumber(
  num: number | string | undefined | null,
  options?: Intl.NumberFormatOptions,
  fallback = "0"
): string {
  if (num === undefined || num === null) return fallback;
  const n = typeof num === "string" ? parseFloat(num) : num;
  if (isNaN(n)) return fallback;
  return n.toLocaleString("en-IN", options);
}

/**
 * Safely formats a date string or object.
 * Prevents crashes on invalid dates.
 */
export function formatDate(
  date: string | number | Date | undefined | null,
  options: Intl.DateTimeFormatOptions = {
    day: "numeric",
    month: "short",
    year: "numeric",
  },
  fallback = "—"
): string {
  if (!date) return fallback;
  const d = new Date(date);
  if (isNaN(d.getTime())) return fallback;
  return d.toLocaleString("en-IN", options);
}
