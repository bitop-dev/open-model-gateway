import { describe, expect, it } from "vitest";
import { MAX_MICROUSD, dollarsToMicroUsd, formatMicroUsd, formatUsd as formatReadableUsd, microUsdError, microUsdToDollars } from "./governance";
import { chargeBatch, compareDecimal as comparePriceDecimal, convertUsd, formatDecimalMicroUsd as formatPriceDecimal, formatUsd, microUsdToUsdText, usdToMicroUsd } from "./pricing";
import { compareDecimal as compareUsageDecimal, formatDecimalMicroUsd as formatUsageDecimal, microUsdDecimal } from "./usage";

/*
 * Generated cases for the exact money helpers: USD text <-> integer micro-USD
 * (pricing.ts, governance.ts) and the display formatters (governance.ts,
 * usage.ts). Every property runs CASES generated inputs from a fixed seed, so a
 * failure reproduces; the message names the seed and the input. The oracle in
 * this file is BigInt and string arithmetic only.
 *
 * Values are drawn across magnitudes (a random digit count, then random
 * digits), with the edges mixed in: 0, 1, a cent, a dollar, powers of ten and
 * their neighbours, and i64::MAX and its neighbours.
 */

const CASES = 2000;
const MIN_CHECKED = 1000;
const SEED = 0x5eed_c0de;
const MILLION = 1_000_000n;

/** mulberry32: a small deterministic 32-bit generator. */
function generator(seed: number) {
  let state = seed >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  };
  const below = (n: number) => next() % n;
  const digits = (count: number) => Array.from({ length: count }, () => String(below(10))).join("");
  const pick = <T,>(items: readonly T[]): T => items[below(items.length)];
  /** A non-negative integer of up to `maxDigits` digits. */
  const integer = (maxDigits: number) => BigInt(digits(1 + below(maxDigits)));
  const EDGES = [0n, 1n, 9n, 10n, 9999n, 10000n, 999999n, MILLION, MILLION + 1n, 10n ** 12n, 10n ** 18n - 1n, MAX_MICROUSD - MILLION, MAX_MICROUSD - 1n, MAX_MICROUSD];
  /** A micro-USD amount in [0, i64::MAX]. */
  const microusd = (): bigint => {
    if (below(8) === 0) return pick(EDGES);
    const value = integer(19);
    return value > MAX_MICROUSD ? value % (MAX_MICROUSD + 1n) : value;
  };
  return { next, below, digits, pick, integer, microusd };
}

/**
 * Runs `property` on CASES generated cases; the label carries the seed and case
 * number. A property returns "skip" for a draw outside its domain; at least
 * MIN_CHECKED cases must be checked.
 */
function forAll(name: string, property: (random: ReturnType<typeof generator>, label: string) => void | "skip") {
  const random = generator(SEED ^ [...name].reduce((h, c) => Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0, 2166136261));
  let checked = 0;
  for (let n = 0; n < CASES; n += 1) if (property(random, `${name} (seed ${SEED}, case ${n})`) !== "skip") checked += 1;
  expect(checked, `${name}: generated cases checked`).toBeGreaterThanOrEqual(MIN_CHECKED);
}

/** Oracle: exact micro-USD of a dollar display ("$1,234.5", "1234.50", "$0.0000005" -> scaled). */
function displayed(text: string): { units: bigint; scale: number } {
  const match = /^\$?(\d{1,3}(?:,\d{3})*|\d+)\.(\d+)$/.exec(text);
  if (!match) throw new Error(`not a dollar display: ${JSON.stringify(text)}`);
  const [, whole, fraction] = match;
  return { units: BigInt(whole.replaceAll(",", "") + fraction), scale: fraction.length };
}
/** Oracle: a display as exact micro-USD, when it has at most six decimals. */
function displayedMicroUsd(text: string): bigint {
  const { units, scale } = displayed(text);
  if (scale > 6) throw new Error(`more than six decimals: ${text}`);
  return units * 10n ** BigInt(6 - scale);
}
/** Oracle: a decimal string's exact value as units at `scale`. */
function scaled(text: string, scale: number): bigint {
  const [whole, fraction = ""] = text.split(".");
  if (fraction.length > scale) throw new Error(`more than ${scale} decimals: ${text}`);
  return BigInt(whole + fraction.padEnd(scale, "0"));
}
/** Oracle: plain dollar text for micro-USD with exactly six decimals. */
const sixDecimals = (value: bigint) => `${value / MILLION}.${(value % MILLION).toString().padStart(6, "0")}`;
const sign = (a: bigint, b: bigint) => (a < b ? -1 : a > b ? 1 : 0);

describe("exact money helpers: generated cases", () => {
  it("round-trips micro-USD through USD text across [0, i64::MAX]", () => {
    forAll("round trip", (random, label) => {
      const value = random.microusd();
      const text = microUsdToUsdText(value);
      expect(usdToMicroUsd(text), label).toEqual({ ok: true, microusd: value });
      expect(formatUsd(value), label).toBe(`$${text}`);
      const dollars = microUsdToDollars(value.toString());
      expect(dollarsToMicroUsd(dollars), label).toBe(value.toString());
      expect(usdToMicroUsd(dollars), label).toEqual({ ok: true, microusd: value });
      expect(usdToMicroUsd(sixDecimals(value)), label).toEqual({ ok: true, microusd: value });
      expect(dollarsToMicroUsd(microUsdDecimal(value.toString())), label).toBe(value.toString());
      expect(displayedMicroUsd(formatMicroUsd(value.toString())), label).toBe(value);
      expect(microUsdError(value.toString()), label).toBeUndefined();
    });
  });

  it("formats totals of many i64 amounts exactly, past i64::MAX", () => {
    forAll("aggregate", (random, label) => {
      const parts = Array.from({ length: 1 + random.below(64) }, () => random.microusd());
      const total = parts.reduce((a, b) => a + b, 0n);
      const text = total.toString();
      expect(displayedMicroUsd(formatMicroUsd(text)), label).toBe(total);
      expect(displayedMicroUsd(microUsdDecimal(text)), label).toBe(total);
      expect(displayedMicroUsd(formatUsageDecimal(text)), label).toBe(total);
      expect(displayedMicroUsd(formatPriceDecimal(text)!), label).toBe(total);
      // Entry-sized parsers stay bounded: past i64::MAX is a range error, never a wrapped or rounded value.
      if (total > MAX_MICROUSD) {
        expect(usdToMicroUsd(microUsdToUsdText(total)), label).toEqual({ ok: false, reason: "range" });
        expect(() => dollarsToMicroUsd(sixDecimals(total)), label).toThrow();
        expect(microUsdError(text), label).toBeDefined();
      } else {
        expect(usdToMicroUsd(microUsdToUsdText(total)), label).toEqual({ ok: true, microusd: total });
      }
    });
  });

  it("preserves order exactly", () => {
    forAll("order", (random, label) => {
      const a = random.microusd(), b = random.below(4) === 0 ? a + BigInt(random.below(3)) - 1n : random.microusd();
      if (b < 0n || b > MAX_MICROUSD) return "skip";
      const expected = sign(a, b);
      const [da, db] = [microUsdToDollars(a.toString()), microUsdToDollars(b.toString())];
      expect(comparePriceDecimal(da, db), label).toBe(expected);
      expect(compareUsageDecimal(da, db), label).toBe(expected);
      expect(comparePriceDecimal(a.toString(), b.toString()), label).toBe(expected);
      const [pa, pb] = [usdToMicroUsd(microUsdToUsdText(a)), usdToMicroUsd(microUsdToUsdText(b))];
      expect(pa.ok && pb.ok && sign(pa.microusd, pb.microusd), label).toBe(expected);
      // Distinct amounts never share a display.
      expect(formatMicroUsd(a.toString()) === formatMicroUsd(b.toString()), label).toBe(expected === 0);
      // The rounded reading display never reverses an order (it may tie).
      const [ra, rb] = [displayedMicroUsd(formatReadableUsd(a.toString())), displayedMicroUsd(formatReadableUsd(b.toString()))];
      expect(expected === 0 ? ra === rb : expected < 0 ? ra <= rb : ra >= rb, label).toBe(true);
    });
  });

  it("keeps six decimals exactly, with no floating-point drift", () => {
    forAll("precision", (random, label) => {
      const whole = random.integer(13), fraction = random.digits(1 + random.below(6));
      const expected = whole * MILLION + scaled(`0.${fraction}`, 6);
      if (expected > MAX_MICROUSD) return "skip";
      const text = `${whole}.${fraction}`;
      expect(usdToMicroUsd(text), label).toEqual({ ok: true, microusd: expected });
      expect(dollarsToMicroUsd(text), label).toBe(expected.toString());
      // Trailing zeros past the sixth decimal are exact in the editor; a non-zero digit there is refused, never rounded.
      const zeros = "0".repeat(1 + random.below(20));
      expect(usdToMicroUsd(`${whole}.${fraction.padEnd(6, "0")}${zeros}`), label).toEqual({ ok: true, microusd: expected });
      const extra = `${whole}.${fraction.padEnd(6, "0")}${random.digits(random.below(4))}${1 + random.below(9)}`;
      expect(usdToMicroUsd(extra), label).toEqual({ ok: false, reason: "precision" });
      expect(() => dollarsToMicroUsd(extra), label).toThrow("up to 6 decimal places");
      // Sums of parsed amounts are exact (0.1 + 0.2 is 0.3 here).
      const other = random.microusd() % (MAX_MICROUSD - expected + 1n);
      const sum = usdToMicroUsd(microUsdToUsdText(expected + other));
      const left = usdToMicroUsd(text), right = usdToMicroUsd(microUsdToUsdText(other));
      expect(sum.ok && left.ok && right.ok && sum.microusd === left.microusd + right.microusd, label).toBe(true);
    });
    expect(usdToMicroUsd("0.3")).toEqual({ ok: true, microusd: (usdToMicroUsd("0.1") as { microusd: bigint }).microusd + (usdToMicroUsd("0.2") as { microusd: bigint }).microusd });
  });

  it("formats fractional micro-USD rates exactly", () => {
    forAll("decimal rates", (random, label) => {
      const whole = random.integer(20), fraction = random.digits(random.below(13));
      const text = fraction ? `${whole}.${fraction}` : whole.toString();
      const scale = 6 + fraction.length;
      const exact = scaled(text, fraction.length);
      for (const shown of [formatUsageDecimal(text), formatPriceDecimal(text)!]) {
        const { units, scale: shownScale } = displayed(shown);
        // Same value: units/10^shownScale dollars === exact/10^scale dollars.
        expect(units * 10n ** BigInt(scale) === exact * 10n ** BigInt(shownScale), `${label}: ${text} -> ${shown}`).toBe(true);
      }
    });
  });

  it("converts batches exactly or not at all, and charges by ceiling", () => {
    const batches = [1, 60, 1000, 3600, 1_000_000];
    forAll("batches", (random, label) => {
      const value = random.integer(12);
      const text = microUsdToUsdText(value);
      const from = random.pick(batches), to = random.pick(batches);
      const converted = convertUsd(text, from, to);
      if (converted === undefined) {
        expect((value * BigInt(to)) % BigInt(from) !== 0n || (value * BigInt(to)) / BigInt(from) > MAX_MICROUSD, label).toBe(true);
      } else {
        const back = usdToMicroUsd(converted);
        expect(back.ok && back.microusd * BigInt(from) === value * BigInt(to), `${label}: ${text} ${from}->${to}`).toBe(true);
      }
      expect(convertUsd(text, from, from), label).toBe(text);
      const count = random.integer(9), batch = BigInt(random.pick(batches));
      const charge = chargeBatch(count, value, batch);
      expect(charge * batch >= count * value && (charge === 0n || (charge - 1n) * batch < count * value), label).toBe(true);
    });
  });

  it("rounds the reading display half up to the cent, and never shows a non-zero amount as $0.00", () => {
    forAll("readable", (random, label) => {
      // Half of the draws sit on or next to a half cent, where half up and half down differ.
      const value = random.below(2) === 0 ? random.microusd() : (random.integer(14) * 10000n + 5000n + BigInt(random.below(3)) - 1n) % (MAX_MICROUSD + 1n);
      const shown = formatReadableUsd(value.toString());
      const back = displayedMicroUsd(shown);
      if (value === 0n) expect(shown, label).toBe("$0.00");
      else expect(back > 0n, `${label}: ${value} -> ${shown}`).toBe(true);
      if (value >= 10000n) {
        expect(back % 10000n, label).toBe(0n);
        expect(back - value > -5000n && back - value <= 5000n, `${label}: ${value} -> ${shown}`).toBe(true);
      }
    });
  });

  it("refuses hostile text in every parser", () => {
    const fixed = [
      "", " ", ".", "1.", ".5", "-1", "-0", "+1", "-0.000001", "1e5", "1E5", "1.5e-3", "1e-6", "0x10", "0X1f", "0b1", "0o7", "1_000",
      "1,000", "$1", "1 000", "1\t0", "1\n0", "NaN", "Infinity", "-Infinity", "nan", "١", "１", "0.1.2", "1..0", "1/2", "١.٥", "null", "undefined",
    ];
    const generated = (random: ReturnType<typeof generator>) => {
      const valid = microUsdToUsdText(random.microusd());
      return random.pick([
        `-${valid}`, `+${valid}`, `${valid}e${random.below(20)}`, `${valid}E-${random.below(20)}`, `0x${random.integer(8).toString(16)}`,
        `${valid} ${valid}`, `${valid},000`, `$${valid}`, `${valid}.`, `.${valid.replace(".", "")}`, `${valid}%`, `${valid} x`,
        `${random.pick(["NaN", "Infinity", "-Infinity"])}`, `${valid}${random.pick(["", "."])}${"1".repeat(30 + random.below(20))}`,
      ]);
    };
    const refusedEverywhere = (text: string, label: string) => {
      const parsed = usdToMicroUsd(text);
      expect(parsed.ok, `${label}: usdToMicroUsd ${JSON.stringify(text)}`).toBe(false);
      expect(() => dollarsToMicroUsd(text), `${label}: dollarsToMicroUsd ${JSON.stringify(text)}`).toThrow();
      expect(microUsdError(text), `${label}: microUsdError ${JSON.stringify(text)}`).toBeDefined();
      expect(formatMicroUsd(text), `${label}: formatMicroUsd ${JSON.stringify(text)}`).toBe("Unknown");
      expect(formatPriceDecimal(text), `${label}: pricing formatDecimalMicroUsd ${JSON.stringify(text)}`).toBeNull();
      expect(formatUsageDecimal(text), `${label}: usage formatDecimalMicroUsd ${JSON.stringify(text)}`).toBe("Unknown");
      expect(convertUsd(text, 1, 1000), `${label}: convertUsd ${JSON.stringify(text)}`).toBeUndefined();
    };
    /*
     * A draw that is all digits (a valid amount followed by a run of 30 or more
     * ones) is well formed but never a valid entry: past i64::MAX, past six
     * decimals, or past an input length bound. Every bounded write parser
     * refuses it, with the reason the oracle predicts; each display formatter
     * shows it exactly within its documented input bound and refuses it past
     * that bound.
     */
    const longNumeric = (text: string, label: string) => {
      const [whole, fraction = ""] = text.split(".");
      expect(whole.length + fraction.length, `${label}: a long digit run`).toBeGreaterThanOrEqual(31);
      const pastSix = /[1-9]/.test(fraction.slice(6));
      const units = BigInt(whole) * MILLION + BigInt(fraction.slice(0, 6).padEnd(6, "0"));
      expect(pastSix || units > MAX_MICROUSD, `${label}: ${text} is not a valid entry`).toBe(true);
      // pricing.ts: at most 40 characters, at most six significant decimals, at most i64::MAX.
      const reason = text.length > 40 ? "format" : pastSix ? "precision" : "range";
      expect(usdToMicroUsd(text), `${label}: usdToMicroUsd ${text}`).toEqual({ ok: false, reason });
      expect(convertUsd(text, 1, 1000), `${label}: convertUsd ${text}`).toBeUndefined();
      expect(convertUsd(text, 1000, 1), `${label}: convertUsd ${text}`).toBeUndefined();
      // governance.ts: at most 32 characters, then the same shape and range rules.
      expect(() => dollarsToMicroUsd(text), `${label}: dollarsToMicroUsd ${text}`).toThrow();
      expect(microUsdError(text), `${label}: microUsdError ${text}`).toBeDefined();
      // An exact display, as units at a scale: the same value as the text read as decimal micro-USD.
      const exactly = (shown: string | null) => {
        const { units: shownUnits, scale } = displayed(shown ?? "");
        return shownUnits * 10n ** BigInt(6 + fraction.length) === scaled(text, fraction.length) * 10n ** BigInt(scale);
      };
      // formatMicroUsd: integer micro-USD of up to 128 digits (read-only totals may pass i64::MAX).
      if (fraction === "") expect(exactly(formatMicroUsd(text)), `${label}: formatMicroUsd ${text}`).toBe(true);
      else expect(formatMicroUsd(text), `${label}: formatMicroUsd ${text}`).toBe("Unknown");
      // pricing formatDecimalMicroUsd: decimal micro-USD of up to 64 characters.
      if (text.length <= 64) expect(exactly(formatPriceDecimal(text)), `${label}: pricing formatDecimalMicroUsd ${text}`).toBe(true);
      else expect(formatPriceDecimal(text), `${label}: pricing formatDecimalMicroUsd ${text}`).toBeNull();
      // usage formatDecimalMicroUsd: up to 64 whole and 64 fraction digits.
      if (whole.length <= 64 && fraction.length <= 64) expect(exactly(formatUsageDecimal(text)), `${label}: usage formatDecimalMicroUsd ${text}`).toBe(true);
      else expect(formatUsageDecimal(text), `${label}: usage formatDecimalMicroUsd ${text}`).toBe("Unknown");
      return reason;
    };
    for (const text of fixed) refusedEverywhere(text, "fixed");
    const reasons = new Map<string, number>();
    forAll("hostile", (random, label) => {
      const text = generated(random);
      if (/^\d+(?:\.\d+)?$/.test(text)) {
        const reason = longNumeric(text, label);
        reasons.set(reason, (reasons.get(reason) ?? 0) + 1);
      } else {
        refusedEverywhere(text, label);
      }
    });
    // The digit-run draws are checked, not skipped, and they reach every refusal reason.
    expect([...reasons.keys()].sort(), "reasons reached by long digit runs").toEqual(["format", "precision", "range"]);
    expect([...reasons.values()].reduce((a, b) => a + b, 0), "long digit runs checked").toBeGreaterThanOrEqual(20);
    // The display bounds themselves: at each bound the display is exact, one past it is refused.
    expect(formatMicroUsd("9".repeat(128))).toBe(`$${"9".repeat(122).replace(/\B(?=(\d{3})+(?!\d))/g, ",")}.999999`);
    expect(formatMicroUsd("9".repeat(129))).toBe("Unknown");
    expect(formatPriceDecimal("1".repeat(64))).not.toBeNull();
    expect(formatPriceDecimal("1".repeat(65))).toBeNull();
    expect(formatUsageDecimal(`${"1".repeat(64)}.${"1".repeat(64)}`)).not.toBe("Unknown");
    expect(formatUsageDecimal("1".repeat(65))).toBe("Unknown");
    expect(formatUsageDecimal(`1.${"1".repeat(65)}`)).toBe("Unknown");
    // Past i64::MAX by one micro-USD: a range error, never a wrapped value.
    expect(usdToMicroUsd(microUsdToUsdText(MAX_MICROUSD + 1n))).toEqual({ ok: false, reason: "range" });
    expect(() => dollarsToMicroUsd(sixDecimals(MAX_MICROUSD + 1n))).toThrow("Amount cannot exceed");
    expect(microUsdError((MAX_MICROUSD + 1n).toString())).toBe("Amount cannot exceed $9,223,372,036,854.775807 USD.");
  });
});
