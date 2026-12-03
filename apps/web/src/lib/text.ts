/** Formats a count with singular/plural noun ("1 model", "3 models"). */
export function plural(n: number, singular: string, pluralForm = `${singular}s`): string {
  return `${n} ${n === 1 ? singular : pluralForm}`;
}

/** Formats a grouped integer count with singular/plural noun ("1,200 days"). */
export function pluralFormatted(n: number, singular: string, pluralForm = `${singular}s`): string {
  return `${n.toLocaleString("en-US")} ${n === 1 ? singular : pluralForm}`;
}
