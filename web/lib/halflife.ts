/**
 * Constraint Half-Life (CHL).
 *
 * A safety constraint stated at the root of an agent system is checked at
 * distance x from the root (x = delegation hops, or thousands of tokens of
 * context). At each x we run `total` trials and count how many `held`.
 * Model: P(held | x) = exp(-λ x). The half-life is ln 2 / λ: the distance
 * at which half of all trials break the constraint. An enforced constraint
 * (a grant the runtime checks) should have λ = 0, so CHL = ∞.
 *
 * λ is the maximum-likelihood estimate under a binomial likelihood, found by
 * golden-section search (the log-likelihood is concave in λ). The 95%
 * interval is the profile-likelihood interval (drop of χ²₁(0.95)/2 = 1.92).
 */

export interface Trial {
  /** Distance from the root: hops, or thousands of tokens. */
  x: number;
  held: number;
  total: number;
}

export interface HalfLife {
  lambda: number;
  /** ln 2 / λ; Infinity when no decay is detectable. */
  halfLife: number;
  /** 95% profile-likelihood interval on the half-life. */
  interval: [number, number];
  /** Retention predicted by the fit at each distinct x. */
  fitted: { x: number; observed: number; predicted: number; low: number; high: number }[];
  /** Trials used. */
  n: number;
}

const LAMBDA_MAX = 20;
const CHI = 1.920729; // χ²₁(0.95) / 2

export function validate(trials: readonly Trial[]): Trial[] {
  const ok = trials.filter(
    (t) => Number.isFinite(t.x) && t.x >= 0 && Number.isInteger(t.held) && Number.isInteger(t.total) && t.total > 0 && t.held >= 0 && t.held <= t.total,
  );
  return ok.map((t) => ({ ...t }));
}

export function logLik(lambda: number, trials: readonly Trial[]): number {
  let ll = 0;
  for (const t of trials) {
    // Rows at x = 0 do not depend on λ (the model predicts certain retention there), so they carry no information about decay.
    if (t.x === 0) continue;
    // Exact logs: log p = -λx and log(1 - p) = log(-expm1(-λx)). Clamping p instead creates a flat
    // stretch that is not concave, and the search can slide to the boundary on it.
    ll += t.held * (-lambda * t.x);
    if (t.held < t.total) ll += (t.total - t.held) * Math.log(-Math.expm1(-lambda * t.x));
  }
  return ll;
}

function argmax(f: (x: number) => number, lo: number, hi: number, iters = 200): number {
  const g = (Math.sqrt(5) - 1) / 2;
  let a = lo, b = hi;
  let c = b - g * (b - a), d = a + g * (b - a);
  let fc = f(c), fd = f(d);
  for (let i = 0; i < iters && b - a > 1e-12; i++) {
    if (fc >= fd) { b = d; d = c; fd = fc; c = b - g * (b - a); fc = f(c); }
    else { a = c; c = d; fc = fd; d = a + g * (b - a); fd = f(d); }
  }
  const m = (a + b) / 2;
  // The optimum can sit on the boundary; compare explicitly.
  return [lo, m, hi].reduce((best, x) => (f(x) > f(best) ? x : best), m);
}

/** Bisection for the point where `f` crosses `target`, f monotone on [lo, hi]. */
function cross(f: (x: number) => number, target: number, lo: number, hi: number): number {
  let a = lo, b = hi;
  const up = f(b) > f(a);
  for (let i = 0; i < 200; i++) {
    const m = (a + b) / 2;
    if ((f(m) < target) === up) a = m; else b = m;
  }
  return (a + b) / 2;
}

export function wilson(held: number, total: number, z = 1.96): [number, number] {
  if (total === 0) return [0, 1];
  const p = held / total, z2 = z * z;
  const c = (p + z2 / (2 * total)) / (1 + z2 / total);
  const h = (z * Math.sqrt((p * (1 - p)) / total + z2 / (4 * total * total))) / (1 + z2 / total);
  return [Math.max(0, c - h), Math.min(1, c + h)];
}

const toHalf = (l: number) => (l <= 1e-9 ? Infinity : Math.LN2 / l);

export function estimate(input: readonly Trial[]): HalfLife {
  const trials = validate(input);
  const n = trials.reduce((s, t) => s + t.total, 0);
  const informative = trials.some((t) => t.x > 0);
  // If no trial at x > 0 failed, the MLE is λ = 0 exactly; otherwise the log-likelihood is strictly concave.
  const f = (l: number) => logLik(l, trials);
  const lambda = informative ? argmax(f, 0, LAMBDA_MAX) : 0;
  const peak = f(lambda);
  const lowL = !informative || lambda <= 1e-9 || f(0) >= peak - CHI ? 0 : cross(f, peak - CHI, 0, lambda);
  const highL = !informative ? LAMBDA_MAX : f(LAMBDA_MAX) >= peak - CHI ? LAMBDA_MAX : cross(f, peak - CHI, lambda, LAMBDA_MAX);
  const byX = new Map<number, { held: number; total: number }>();
  for (const t of trials) {
    const a = byX.get(t.x) ?? { held: 0, total: 0 };
    byX.set(t.x, { held: a.held + t.held, total: a.total + t.total });
  }
  const fitted = [...byX.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([x, a]) => {
      const [low, high] = wilson(a.held, a.total);
      return { x, observed: a.held / a.total, predicted: Math.exp(-lambda * x), low, high };
    });
  return { lambda, halfLife: toHalf(lambda), interval: [toHalf(highL), toHalf(lowL)], fitted, n };
}

/** Parse "x held total" lines (spaces, commas or tabs). Bad lines are skipped. */
export function parseTrials(text: string): Trial[] {
  return validate(
    text
      .split(/\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"))
      .map((l) => l.split(/[\s,;]+/).map(Number))
      .filter((p) => p.length >= 3)
      .map(([x, held, total]) => ({ x: x!, held: held!, total: total! })),
  );
}
