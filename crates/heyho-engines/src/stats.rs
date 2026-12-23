// SPDX-License-Identifier: MIT OR Apache-2.0
//! **StatLens** — Pure-Rust Comprehensive Statistical Analysis Suite.
//!
//! Zero external crates.io dependencies. Every hypothesis test, correlation,
//! regression, survival estimator, and calibration metric strictly validates
//! finite numerical inputs and rejects `NaN`/`Inf` rather than silently
//! fabricating `p = 0.0` or degenerate statistics.
//!
//! Includes:
//! - Descriptive statistics (`n`, `mean`, `median`, sample/population `std`,
//!   `iqr`, Fisher-Pearson `skewness`, excess `kurtosis`, Type-7 `quantiles`).
//! - Exact special functions (Lanczos `ln_gamma`, regularized incomplete beta
//!   via Lentz continued fraction, regularized incomplete gamma, exact normal
//!   CDF/quantile, Student-t, Chi-square, F distributions, beta quantile).
//! - Parametric & non-parametric hypothesis tests: one-sample, Welch two-sample,
//!   Student pooled two-sample, and paired t-tests; Mann-Whitney U (with tie
//!   correction); Wilcoxon signed-rank (exact DP for small untied samples,
//!   tie-corrected normal approximation otherwise); Kruskal-Wallis H; one-way
//!   ANOVA F-test; Chi-square goodness-of-fit and contingency; Fisher exact 2x2.
//! - Correlation & regression: Pearson `r`, Spearman `rho`, OLS simple &
//!   multiple regression (Householder QR), and logistic regression (damped IRLS).
//! - Clinical & bioinformatics rigor: exact Clopper-Pearson binomial CI, Wilson
//!   score CI, deterministic seeded patient/cluster bootstrap CI,
//!   Benjamini-Hochberg FDR and Holm-Bonferroni adjustments, Kaplan-Meier
//!   survival curves with Greenwood SE + Mantel-Haenszel log-rank test, and
//!   empirical ROC-AUC, PR-AUC, Brier score, and Expected Calibration Error.

use heyho_core::error::{HeyHoError, Result};
use std::cmp::Ordering;
use std::f64::consts::{PI, SQRT_2};

const FPMIN: f64 = 1.0e-300;
const CF_EPS: f64 = 3.0e-14;
const CF_MAX_ITER: usize = 300;

// ---------------------------------------------------------------------------
// Input validation helpers
// ---------------------------------------------------------------------------

fn validate_finite_slice(xs: &[f64], label: &str) -> Result<()> {
    for (i, &v) in xs.iter().enumerate() {
        if !v.is_finite() {
            return Err(HeyHoError::InvalidFormat(format!(
                "{label}[{i}] is non-finite ({v})"
            )));
        }
    }
    Ok(())
}

fn validate_finite_scalar(v: f64, label: &str) -> Result<()> {
    if !v.is_finite() {
        return Err(HeyHoError::InvalidFormat(format!(
            "{label} is non-finite ({v})"
        )));
    }
    Ok(())
}

fn validate_confidence(confidence: f64) -> Result<()> {
    validate_finite_scalar(confidence, "confidence")?;
    if !(confidence > 0.0 && confidence < 1.0) {
        return Err(HeyHoError::InvalidFormat(format!(
            "confidence must lie strictly in (0, 1), got {confidence}"
        )));
    }
    Ok(())
}

fn sorted_finite(xs: &[f64], label: &str) -> Result<Vec<f64>> {
    validate_finite_slice(xs, label)?;
    let mut s = xs.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    Ok(s)
}

// ---------------------------------------------------------------------------
// Exact special functions & probability distributions
// ---------------------------------------------------------------------------

/// Natural logarithm of the Gamma function via Lanczos approximation (`g = 7`, `n = 9`).
#[must_use]
pub fn ln_gamma(z: f64) -> f64 {
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if !z.is_finite() || z <= 0.0 {
        return f64::NAN;
    }
    if z < 0.5 {
        return PI.ln() - (PI * z).sin().abs().ln() - ln_gamma(1.0 - z);
    }
    let zm = z - 1.0;
    let mut x = COEFFS[0];
    for (i, &c) in COEFFS.iter().enumerate().skip(1) {
        x += c / (zm + i as f64);
    }
    let t = zm + 7.5;
    0.5 * (2.0 * PI).ln() + (zm + 0.5) * t.ln() - t + x.ln()
}

/// Natural log of the binomial coefficient `C(n, k)`.
#[must_use]
pub fn ln_choose(n: u64, k: u64) -> f64 {
    if k > n {
        return f64::NEG_INFINITY;
    }
    if k == 0 || k == n {
        return 0.0;
    }
    ln_gamma((n + 1) as f64) - ln_gamma((k + 1) as f64) - ln_gamma((n - k + 1) as f64)
}

fn betacf(a: f64, b: f64, x: f64) -> f64 {
    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..=CF_MAX_ITER {
        let mf = m as f64;
        let m2 = 2.0 * mf;
        let aa = mf * (b - mf) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;

        let aa = -(a + mf) * (qab + mf) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < CF_EPS {
            break;
        }
    }
    h
}

/// Regularized incomplete beta function `I_x(a, b)` for `a > 0, b > 0, x in [0, 1]`.
#[must_use]
pub fn regularized_incomplete_beta(a: f64, b: f64, x: f64) -> f64 {
    if !a.is_finite() || !b.is_finite() || !x.is_finite() || a <= 0.0 || b <= 0.0 {
        return f64::NAN;
    }
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let ln_bt = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln();
    let bt = ln_bt.exp();
    let val = if x < (a + 1.0) / (a + b + 2.0) {
        bt * betacf(a, b, x) / a
    } else {
        1.0 - bt * betacf(b, a, 1.0 - x) / b
    };
    val.clamp(0.0, 1.0)
}

/// Regularized lower incomplete gamma function `P(a, x)`.
#[must_use]
pub fn regularized_gamma_p(a: f64, x: f64) -> f64 {
    if !a.is_finite() || !x.is_finite() || a <= 0.0 || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 {
        return 0.0;
    }
    if x < a + 1.0 {
        gamma_series_p(a, x)
    } else {
        (1.0 - gamma_cf_q(a, x)).clamp(0.0, 1.0)
    }
}

/// Regularized upper incomplete gamma function `Q(a, x) = 1 - P(a, x)`.
#[must_use]
pub fn regularized_gamma_q(a: f64, x: f64) -> f64 {
    if !a.is_finite() || !x.is_finite() || a <= 0.0 || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 {
        return 1.0;
    }
    if x < a + 1.0 {
        (1.0 - gamma_series_p(a, x)).clamp(0.0, 1.0)
    } else {
        gamma_cf_q(a, x)
    }
}

fn gamma_series_p(a: f64, x: f64) -> f64 {
    let gln = ln_gamma(a);
    let mut ap = a;
    let mut sum = 1.0 / a;
    let mut del = sum;
    for _ in 0..CF_MAX_ITER {
        ap += 1.0;
        del *= x / ap;
        sum += del;
        if del.abs() < sum.abs() * CF_EPS {
            break;
        }
    }
    (sum * (-x + a * x.ln() - gln).exp()).clamp(0.0, 1.0)
}

fn gamma_cf_q(a: f64, x: f64) -> f64 {
    let gln = ln_gamma(a);
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / FPMIN;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..=CF_MAX_ITER {
        let fi = i as f64;
        let an = -fi * (fi - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = b + an / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < CF_EPS {
            break;
        }
    }
    ((-x + a * x.ln() - gln).exp() * h).clamp(0.0, 1.0)
}

/// Standard normal probability density function.
#[must_use]
pub fn normal_pdf(z: f64) -> f64 {
    (-0.5 * z * z).exp() / (2.0 * PI).sqrt()
}

/// Standard normal cumulative distribution function `Phi(z)`.
#[must_use]
pub fn normal_cdf(z: f64) -> f64 {
    if !z.is_finite() {
        return f64::NAN;
    }
    if z == 0.0 {
        return 0.5;
    }
    let half_q = 0.5 * regularized_gamma_q(0.5, 0.5 * z * z);
    if z > 0.0 {
        (1.0 - half_q).clamp(0.0, 1.0)
    } else {
        half_q.clamp(0.0, 1.0)
    }
}

/// Two-tailed p-value `P(|Z| >= |z|)` for standard normal `Z`, accurate deep into tails.
#[must_use]
pub fn normal_two_tailed_p(z: f64) -> f64 {
    if !z.is_finite() {
        return f64::NAN;
    }
    regularized_gamma_q(0.5, 0.5 * z * z).clamp(0.0, 1.0)
}

/// Error function `erf(x)`.
#[must_use]
pub fn erf(x: f64) -> f64 {
    if !x.is_finite() {
        return f64::NAN;
    }
    2.0 * normal_cdf(x * SQRT_2) - 1.0
}

/// Inverse standard normal CDF `Phi^{-1}(p)` using Acklam's rational approximation
/// polished by two Halley steps to near machine precision.
#[must_use]
pub fn normal_quantile(p: f64) -> f64 {
    if !p.is_finite() || p <= 0.0 || p >= 1.0 {
        return f64::NAN;
    }
    const A: [f64; 6] = [
        -3.969_683_028_665_376e+01,
        2.209_460_984_245_205e+02,
        -2.759_285_104_469_687e+02,
        1.383_577_518_672_690e+02,
        -3.066_479_806_614_716e+01,
        2.506_628_277_459_239e+00,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e+01,
        1.615_858_368_580_409e+02,
        -1.556_989_798_598_866e+02,
        6.680_131_188_771_972e+01,
        -1.328_068_155_288_572e+01,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-03,
        -3.223_964_580_411_365e-01,
        -2.400_758_277_161_838e+00,
        -2.549_732_539_343_734e+00,
        4.374_664_141_464_968e+00,
        2.938_163_982_698_783e+00,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-03,
        3.224_671_290_700_398e-01,
        2.445_134_137_142_996e+00,
        3.754_408_661_907_416e+00,
    ];
    const P_LOW: f64 = 0.02425;
    const P_HIGH: f64 = 1.0 - P_LOW;

    let mut x = if p < P_LOW {
        let q = (-2.0 * p.ln()).sqrt();
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if p <= P_HIGH {
        let q = p - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = (-2.0 * (1.0 - p).ln()).sqrt();
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    };

    for _ in 0..2 {
        let err = normal_cdf(x) - p;
        let pdf = normal_pdf(x);
        if pdf > FPMIN {
            let u = err / pdf;
            x -= u / (1.0 + 0.5 * x * u);
        }
    }
    x
}

/// Student's t cumulative distribution function `P(T <= t)` with `df > 0`.
#[must_use]
pub fn student_t_cdf(t: f64, df: f64) -> f64 {
    if !t.is_finite() || !df.is_finite() || df <= 0.0 {
        return f64::NAN;
    }
    if t == 0.0 {
        return 0.5;
    }
    let x = df / (df + t * t);
    let ib = regularized_incomplete_beta(0.5 * df, 0.5, x);
    if t > 0.0 {
        (1.0 - 0.5 * ib).clamp(0.0, 1.0)
    } else {
        (0.5 * ib).clamp(0.0, 1.0)
    }
}

/// Exact two-tailed Student-t p-value `P(|T| >= |t|)`.
#[must_use]
pub fn student_t_two_tailed_p(t: f64, df: f64) -> f64 {
    if !t.is_finite() || !df.is_finite() || df <= 0.0 {
        return f64::NAN;
    }
    let x = df / (df + t * t);
    regularized_incomplete_beta(0.5 * df, 0.5, x).clamp(0.0, 1.0)
}

/// Chi-square upper-tail survival function `P(X^2 >= x)` with `df > 0`.
#[must_use]
pub fn chi_square_sf(x: f64, df: f64) -> f64 {
    if !x.is_finite() || !df.is_finite() || df <= 0.0 {
        return f64::NAN;
    }
    if x <= 0.0 {
        return 1.0;
    }
    regularized_gamma_q(0.5 * df, 0.5 * x).clamp(0.0, 1.0)
}

/// F-distribution upper-tail survival function `P(F >= f)` with `df1, df2 > 0`.
#[must_use]
pub fn f_dist_sf(f: f64, df1: f64, df2: f64) -> f64 {
    if !f.is_finite() || !df1.is_finite() || !df2.is_finite() || df1 <= 0.0 || df2 <= 0.0 {
        return f64::NAN;
    }
    if f <= 0.0 {
        return 1.0;
    }
    let x = df2 / (df2 + df1 * f);
    regularized_incomplete_beta(0.5 * df2, 0.5 * df1, x).clamp(0.0, 1.0)
}

/// Inverse regularized incomplete beta `I_x^{-1}(a, b) = p` via safeguarded
/// Newton-bisection on `[0, 1]`. Used for exact Clopper-Pearson intervals.
#[must_use]
pub fn beta_quantile(a: f64, b: f64, p: f64) -> f64 {
    if !a.is_finite() || !b.is_finite() || !p.is_finite() || a <= 0.0 || b <= 0.0 {
        return f64::NAN;
    }
    if p <= 0.0 {
        return 0.0;
    }
    if p >= 1.0 {
        return 1.0;
    }
    let ln_norm = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b);
    let mut lo = 0.0_f64;
    let mut hi = 1.0_f64;
    let mut x = a / (a + b);

    for _ in 0..200 {
        let fx = regularized_incomplete_beta(a, b, x) - p;
        if fx.abs() < 1e-13 || (hi - lo) < 1e-14 {
            return x;
        }
        if fx < 0.0 {
            lo = x;
        } else {
            hi = x;
        }
        let log_pdf = ln_norm + (a - 1.0) * x.ln() + (b - 1.0) * (1.0 - x).ln();
        let pdf = log_pdf.exp();
        x = if pdf.is_finite() && pdf > 1e-30 {
            let cand = x - fx / pdf;
            if cand > lo && cand < hi {
                cand
            } else {
                0.5 * (lo + hi)
            }
        } else {
            0.5 * (lo + hi)
        };
    }
    0.5 * (lo + hi)
}

// ---------------------------------------------------------------------------
// Descriptive statistics
// ---------------------------------------------------------------------------

/// Comprehensive descriptive summary statistics for a numeric sample.
#[derive(Clone, Debug, PartialEq)]
pub struct DescriptiveStats {
    pub n: usize,
    pub mean: f64,
    pub median: f64,
    pub std: f64,
    pub pop_std: f64,
    pub variance: f64,
    pub min: f64,
    pub max: f64,
    pub q1: f64,
    pub q3: f64,
    pub iqr: f64,
    pub skewness: f64,
    pub kurtosis: f64,
}

/// Computes the Type-7 (R / NumPy default) empirical quantile for `p in [0, 1]`.
pub fn quantile(data: &[f64], p: f64) -> Result<f64> {
    if data.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "quantile requires non-empty data".into(),
        ));
    }
    validate_finite_scalar(p, "p")?;
    if !(0.0..=1.0).contains(&p) {
        return Err(HeyHoError::InvalidFormat(format!(
            "quantile probability p must be in [0, 1], got {p}"
        )));
    }
    let s = sorted_finite(data, "data")?;
    Ok(quantile_sorted(&s, p))
}

fn quantile_sorted(sorted: &[f64], p: f64) -> f64 {
    let n = sorted.len();
    if n == 1 {
        return sorted[0];
    }
    let idx = p * (n - 1) as f64;
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    let frac = idx - lo as f64;
    sorted[lo] * (1.0 - frac) + sorted[hi] * frac
}

/// Computes multiple quantiles in one sort pass.
pub fn quantiles(data: &[f64], probs: &[f64]) -> Result<Vec<f64>> {
    if data.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "quantiles requires non-empty data".into(),
        ));
    }
    validate_finite_slice(probs, "probs")?;
    for &p in probs {
        if !(0.0..=1.0).contains(&p) {
            return Err(HeyHoError::InvalidFormat(format!(
                "quantile probability must be in [0, 1], got {p}"
            )));
        }
    }
    let s = sorted_finite(data, "data")?;
    Ok(probs.iter().map(|&p| quantile_sorted(&s, p)).collect())
}

/// Computes comprehensive descriptive statistics for a finite sample (`n >= 1`).
pub fn descriptive_stats(data: &[f64]) -> Result<DescriptiveStats> {
    if data.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "descriptive_stats requires at least one observation".into(),
        ));
    }
    let s = sorted_finite(data, "data")?;
    let n = s.len();
    let nf = n as f64;
    let mean = s.iter().sum::<f64>() / nf;

    let mut m2 = 0.0;
    let mut m3 = 0.0;
    let mut m4 = 0.0;
    for &x in &s {
        let d = x - mean;
        let d2 = d * d;
        m2 += d2;
        m3 += d2 * d;
        m4 += d2 * d2;
    }
    let pop_var = m2 / nf;
    let variance = if n > 1 { m2 / (nf - 1.0) } else { 0.0 };
    let pop_std = pop_var.sqrt();
    let std = variance.sqrt();

    let skewness = if n >= 3 && pop_var > 0.0 {
        let g1 = (m3 / nf) / pop_var.powf(1.5);
        ((nf * (nf - 1.0)).sqrt() / (nf - 2.0)) * g1
    } else {
        0.0
    };

    let kurtosis = if n >= 4 && pop_var > 0.0 {
        let g2 = (m4 / nf) / (pop_var * pop_var) - 3.0;
        ((nf - 1.0) / ((nf - 2.0) * (nf - 3.0))) * ((nf + 1.0) * g2 + 6.0)
    } else if n >= 2 && pop_var > 0.0 {
        (m4 / nf) / (pop_var * pop_var) - 3.0
    } else {
        0.0
    };

    let q1 = quantile_sorted(&s, 0.25);
    let median = quantile_sorted(&s, 0.50);
    let q3 = quantile_sorted(&s, 0.75);

    Ok(DescriptiveStats {
        n,
        mean,
        median,
        std,
        pop_std,
        variance,
        min: s[0],
        max: s[n - 1],
        q1,
        q3,
        iqr: q3 - q1,
        skewness,
        kurtosis,
    })
}

fn sample_mean_var(xs: &[f64]) -> (f64, f64) {
    let n = xs.len() as f64;
    let mean = xs.iter().sum::<f64>() / n;
    let ss: f64 = xs.iter().map(|&x| (x - mean) * (x - mean)).sum();
    (mean, ss / (n - 1.0))
}

// ---------------------------------------------------------------------------
// Parametric & Non-Parametric Hypothesis Tests
// ---------------------------------------------------------------------------

/// Result of a one-sample, Welch, Student, or paired t-test.
#[derive(Clone, Debug, PartialEq)]
pub struct TTestResult {
    pub t_stat: f64,
    pub df: f64,
    pub p_value: f64,
    pub mean_diff: f64,
    pub std_error: f64,
    pub cohens_d: f64,
}

/// One-sample Student t-test against hypothesized mean `mu0`.
pub fn one_sample_t_test(x: &[f64], mu0: f64) -> Result<TTestResult> {
    validate_finite_slice(x, "x")?;
    validate_finite_scalar(mu0, "mu0")?;
    if x.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "one_sample_t_test requires at least 2 observations".into(),
        ));
    }
    let (mean, var) = sample_mean_var(x);
    let diff = mean - mu0;
    let df = (x.len() - 1) as f64;
    let se = (var / x.len() as f64).sqrt();
    if se == 0.0 {
        if diff == 0.0 {
            return Ok(TTestResult {
                t_stat: 0.0,
                df,
                p_value: 1.0,
                mean_diff: 0.0,
                std_error: 0.0,
                cohens_d: 0.0,
            });
        }
        return Err(HeyHoError::InvalidFormat(
            "one_sample_t_test has zero variance with non-zero mean difference".into(),
        ));
    }
    let t_stat = diff / se;
    let p_value = student_t_two_tailed_p(t_stat, df);
    let cohens_d = diff / var.sqrt();
    Ok(TTestResult {
        t_stat,
        df,
        p_value,
        mean_diff: diff,
        std_error: se,
        cohens_d,
    })
}

/// Two-sample t-test: Welch unequal-variance (`welch = true`) or Student pooled-variance (`welch = false`).
pub fn two_sample_t_test(x: &[f64], y: &[f64], welch: bool) -> Result<TTestResult> {
    validate_finite_slice(x, "x")?;
    validate_finite_slice(y, "y")?;
    if x.len() < 2 || y.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "two_sample_t_test requires at least 2 observations per group".into(),
        ));
    }
    let (mx, vx) = sample_mean_var(x);
    let (my, vy) = sample_mean_var(y);
    let nx = x.len() as f64;
    let ny = y.len() as f64;
    let diff = mx - my;

    let (se, df, pooled_sd) = if welch {
        let sx2 = vx / nx;
        let sy2 = vy / ny;
        let se2 = sx2 + sy2;
        if se2 == 0.0 {
            if diff == 0.0 {
                return Ok(TTestResult {
                    t_stat: 0.0,
                    df: nx + ny - 2.0,
                    p_value: 1.0,
                    mean_diff: 0.0,
                    std_error: 0.0,
                    cohens_d: 0.0,
                });
            }
            return Err(HeyHoError::InvalidFormat(
                "welch_t_test has zero variance in both groups with non-zero difference".into(),
            ));
        }
        let num = se2 * se2;
        let den = (sx2 * sx2) / (nx - 1.0) + (sy2 * sy2) / (ny - 1.0);
        let df = num / den;
        let psd = (0.5 * (vx + vy)).sqrt();
        (se2.sqrt(), df, psd)
    } else {
        let df = nx + ny - 2.0;
        let sp2 = ((nx - 1.0) * vx + (ny - 1.0) * vy) / df;
        let se = (sp2 * (1.0 / nx + 1.0 / ny)).sqrt();
        if se == 0.0 {
            if diff == 0.0 {
                return Ok(TTestResult {
                    t_stat: 0.0,
                    df,
                    p_value: 1.0,
                    mean_diff: 0.0,
                    std_error: 0.0,
                    cohens_d: 0.0,
                });
            }
            return Err(HeyHoError::InvalidFormat(
                "student_t_test has zero pooled variance with non-zero difference".into(),
            ));
        }
        (se, df, sp2.sqrt())
    };

    let t_stat = diff / se;
    let p_value = student_t_two_tailed_p(t_stat, df);
    let cohens_d = if pooled_sd > 0.0 { diff / pooled_sd } else { 0.0 };
    Ok(TTestResult {
        t_stat,
        df,
        p_value,
        mean_diff: diff,
        std_error: se,
        cohens_d,
    })
}

/// Convenience wrapper for Welch's unequal-variance two-sample t-test.
pub fn welch_t_test(x: &[f64], y: &[f64]) -> Result<TTestResult> {
    two_sample_t_test(x, y, true)
}

/// Convenience wrapper for Student's pooled-variance two-sample t-test.
pub fn student_t_test(x: &[f64], y: &[f64]) -> Result<TTestResult> {
    two_sample_t_test(x, y, false)
}

/// Paired two-sample t-test on matched observations `(x_i, y_i)`.
pub fn paired_t_test(x: &[f64], y: &[f64]) -> Result<TTestResult> {
    validate_finite_slice(x, "x")?;
    validate_finite_slice(y, "y")?;
    if x.len() != y.len() || x.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "paired_t_test requires equal-length slices with at least 2 pairs".into(),
        ));
    }
    let diffs: Vec<f64> = x.iter().zip(y.iter()).map(|(&a, &b)| a - b).collect();
    one_sample_t_test(&diffs, 0.0)
}

/// Computes average 1-based midranks and returns `(ranks, tie_cubic_sum)` where
/// `tie_cubic_sum = sum(t_j^3 - t_j)`.
fn average_ranks_with_ties(values: &[f64]) -> (Vec<f64>, f64) {
    let n = values.len();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| values[a].partial_cmp(&values[b]).unwrap_or(Ordering::Equal));
    let mut ranks = vec![0.0; n];
    let mut tie_sum = 0.0;
    let mut i = 0;
    while i < n {
        let mut j = i + 1;
        while j < n && values[order[j]] == values[order[i]] {
            j += 1;
        }
        let count = (j - i) as f64;
        if j - i > 1 {
            tie_sum += count * count * count - count;
        }
        let avg_rank = 0.5 * ((i + 1) as f64 + j as f64);
        for &idx in &order[i..j] {
            ranks[idx] = avg_rank;
        }
        i = j;
    }
    (ranks, tie_sum)
}

/// Result of a two-sided Mann-Whitney U test (with tie correction).
#[derive(Clone, Debug, PartialEq)]
pub struct MannWhitneyResult {
    pub u_stat: f64,
    pub u1: f64,
    pub u2: f64,
    pub z_score: f64,
    pub p_value: f64,
    pub rank_biserial_r: f64,
}

/// Mann-Whitney U rank-sum test with average tie ranks and tie-corrected variance.
pub fn mann_whitney_u(x: &[f64], y: &[f64]) -> Result<MannWhitneyResult> {
    validate_finite_slice(x, "x")?;
    validate_finite_slice(y, "y")?;
    if x.is_empty() || y.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "mann_whitney_u requires non-empty samples".into(),
        ));
    }
    let n1 = x.len() as f64;
    let n2 = y.len() as f64;
    let n_total = n1 + n2;

    let mut combined = Vec::with_capacity(x.len() + y.len());
    combined.extend_from_slice(x);
    combined.extend_from_slice(y);
    let (ranks, tie_sum) = average_ranks_with_ties(&combined);

    let r1: f64 = ranks[..x.len()].iter().sum();
    let u1 = r1 - 0.5 * n1 * (n1 + 1.0);
    let u2 = n1 * n2 - u1;
    let u_stat = u1.min(u2);
    let mean_u = 0.5 * n1 * n2;
    let rank_biserial_r = 1.0 - (2.0 * u_stat) / (n1 * n2);

    let denom = n_total * (n_total - 1.0);
    let var_u = if denom > 0.0 {
        (n1 * n2 / 12.0) * ((n_total + 1.0) - tie_sum / denom)
    } else {
        0.0
    };
    if var_u <= 0.0 {
        return Ok(MannWhitneyResult {
            u_stat,
            u1,
            u2,
            z_score: 0.0,
            p_value: 1.0,
            rank_biserial_r: 0.0,
        });
    }
    let z_abs = ((u1 - mean_u).abs() - 0.5).max(0.0) / var_u.sqrt();
    let z_score = if u1 >= mean_u { z_abs } else { -z_abs };
    let p_value = normal_two_tailed_p(z_abs);
    Ok(MannWhitneyResult {
        u_stat,
        u1,
        u2,
        z_score,
        p_value,
        rank_biserial_r,
    })
}

/// Result of a Wilcoxon signed-rank paired test.
#[derive(Clone, Debug, PartialEq)]
pub struct WilcoxonResult {
    pub w_stat: f64,
    pub w_plus: f64,
    pub w_minus: f64,
    pub n_nonzero: usize,
    pub z_score: f64,
    pub p_value: f64,
    pub exact: bool,
}

/// Wilcoxon signed-rank test on paired observations `(x_i, y_i)`.
/// Uses exact subset-sum enumeration when `n_nonzero <= 25` without ties,
/// and tie-corrected normal approximation otherwise.
pub fn wilcoxon_signed_rank(x: &[f64], y: &[f64]) -> Result<WilcoxonResult> {
    validate_finite_slice(x, "x")?;
    validate_finite_slice(y, "y")?;
    if x.len() != y.len() || x.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "wilcoxon_signed_rank requires non-empty equal-length slices".into(),
        ));
    }
    let diffs: Vec<f64> = x
        .iter()
        .zip(y.iter())
        .map(|(&a, &b)| a - b)
        .filter(|&d| d != 0.0)
        .collect();
    let n = diffs.len();
    if n == 0 {
        return Ok(WilcoxonResult {
            w_stat: 0.0,
            w_plus: 0.0,
            w_minus: 0.0,
            n_nonzero: 0,
            z_score: 0.0,
            p_value: 1.0,
            exact: true,
        });
    }
    let abs_diffs: Vec<f64> = diffs.iter().map(|d| d.abs()).collect();
    let (ranks, tie_sum) = average_ranks_with_ties(&abs_diffs);

    let mut w_plus = 0.0;
    let mut w_minus = 0.0;
    for (&d, &r) in diffs.iter().zip(ranks.iter()) {
        if d > 0.0 {
            w_plus += r;
        } else {
            w_minus += r;
        }
    }
    let w_stat = w_plus.min(w_minus);
    let nf = n as f64;
    let mean_w = 0.25 * nf * (nf + 1.0);
    let var_w = (nf * (nf + 1.0) * (2.0 * nf + 1.0) / 24.0) - tie_sum / 48.0;
    let z_score = if var_w > 0.0 {
        let z_abs = ((w_plus - mean_w).abs() - 0.5).max(0.0) / var_w.sqrt();
        if w_plus >= mean_w { z_abs } else { -z_abs }
    } else {
        0.0
    };

    if n <= 25 && tie_sum == 0.0 {
        let max_sum = n * (n + 1) / 2;
        let mut dp = vec![0_u64; max_sum + 1];
        dp[0] = 1;
        for r in 1..=n {
            for s in (r..=max_sum).rev() {
                dp[s] += dp[s - r];
            }
        }
        let target = w_stat.floor() as usize;
        let tail_ways: u64 = dp.iter().take(target + 1).sum();
        let total_ways = 1_u64 << n;
        let p_value = (2.0 * (tail_ways as f64) / (total_ways as f64)).min(1.0);
        return Ok(WilcoxonResult {
            w_stat,
            w_plus,
            w_minus,
            n_nonzero: n,
            z_score,
            p_value,
            exact: true,
        });
    }

    let p_value = if var_w > 0.0 {
        normal_two_tailed_p(z_score.abs())
    } else {
        1.0
    };
    Ok(WilcoxonResult {
        w_stat,
        w_plus,
        w_minus,
        n_nonzero: n,
        z_score,
        p_value,
        exact: false,
    })
}

/// Result of a Kruskal-Wallis H rank test across `k >= 2` independent groups.
#[derive(Clone, Debug, PartialEq)]
pub struct KruskalWallisResult {
    pub h_stat: f64,
    pub df: f64,
    pub p_value: f64,
    pub tie_correction: f64,
}

/// Kruskal-Wallis H test with tie adjustment.
pub fn kruskal_wallis(groups: &[&[f64]]) -> Result<KruskalWallisResult> {
    if groups.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "kruskal_wallis requires at least 2 groups".into(),
        ));
    }
    let mut combined = Vec::new();
    for (g_idx, g) in groups.iter().enumerate() {
        if g.is_empty() {
            return Err(HeyHoError::InvalidFormat(format!(
                "kruskal_wallis group {g_idx} is empty"
            )));
        }
        validate_finite_slice(g, &format!("group[{g_idx}]"))?;
        combined.extend_from_slice(g);
    }
    let n_total = combined.len() as f64;
    let df = (groups.len() - 1) as f64;
    let (ranks, tie_sum) = average_ranks_with_ties(&combined);

    let mut offset = 0;
    let mut sum_term = 0.0;
    for g in groups {
        let len = g.len();
        let r_sum: f64 = ranks[offset..offset + len].iter().sum();
        sum_term += (r_sum * r_sum) / (len as f64);
        offset += len;
    }

    let h_raw = (12.0 / (n_total * (n_total + 1.0))) * sum_term - 3.0 * (n_total + 1.0);
    let denom = n_total * n_total * n_total - n_total;
    let tie_correction = if denom > 0.0 {
        1.0 - tie_sum / denom
    } else {
        0.0
    };
    if tie_correction <= 0.0 {
        return Ok(KruskalWallisResult {
            h_stat: 0.0,
            df,
            p_value: 1.0,
            tie_correction: 0.0,
        });
    }
    let h_stat = (h_raw / tie_correction).max(0.0);
    let p_value = chi_square_sf(h_stat, df);
    Ok(KruskalWallisResult {
        h_stat,
        df,
        p_value,
        tie_correction,
    })
}

/// Result of a one-way ANOVA F-test.
#[derive(Clone, Debug, PartialEq)]
pub struct AnovaResult {
    pub f_stat: f64,
    pub df_between: f64,
    pub df_within: f64,
    pub ss_between: f64,
    pub ss_within: f64,
    pub ms_between: f64,
    pub ms_within: f64,
    pub p_value: f64,
    pub eta_squared: f64,
}

/// One-way Analysis of Variance (ANOVA) F-test across `k >= 2` groups.
pub fn one_way_anova(groups: &[&[f64]]) -> Result<AnovaResult> {
    if groups.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "one_way_anova requires at least 2 groups".into(),
        ));
    }
    let mut total_n = 0usize;
    let mut grand_sum = 0.0;
    for (i, g) in groups.iter().enumerate() {
        if g.is_empty() {
            return Err(HeyHoError::InvalidFormat(format!(
                "one_way_anova group {i} is empty"
            )));
        }
        validate_finite_slice(g, &format!("group[{i}]"))?;
        total_n += g.len();
        grand_sum += g.iter().sum::<f64>();
    }
    if total_n <= groups.len() {
        return Err(HeyHoError::InvalidFormat(
            "one_way_anova requires total observations > number of groups".into(),
        ));
    }
    let grand_mean = grand_sum / total_n as f64;
    let mut ss_between = 0.0;
    let mut ss_within = 0.0;
    for g in groups {
        let ng = g.len() as f64;
        let mg = g.iter().sum::<f64>() / ng;
        ss_between += ng * (mg - grand_mean) * (mg - grand_mean);
        for &v in *g {
            ss_within += (v - mg) * (v - mg);
        }
    }
    let df_between = (groups.len() - 1) as f64;
    let df_within = (total_n - groups.len()) as f64;
    let ms_between = ss_between / df_between;
    let ms_within = ss_within / df_within;
    let ss_total = ss_between + ss_within;
    let eta_squared = if ss_total > 0.0 {
        ss_between / ss_total
    } else {
        0.0
    };

    if ms_within == 0.0 {
        if ms_between == 0.0 {
            return Ok(AnovaResult {
                f_stat: 0.0,
                df_between,
                df_within,
                ss_between,
                ss_within,
                ms_between,
                ms_within,
                p_value: 1.0,
                eta_squared: 0.0,
            });
        }
        return Err(HeyHoError::InvalidFormat(
            "one_way_anova has zero within-group variance with non-zero between-group variance"
                .into(),
        ));
    }

    let f_stat = ms_between / ms_within;
    let p_value = f_dist_sf(f_stat, df_between, df_within);
    Ok(AnovaResult {
        f_stat,
        df_between,
        df_within,
        ss_between,
        ss_within,
        ms_between,
        ms_within,
        p_value,
        eta_squared,
    })
}

/// Result of a Pearson Chi-square goodness-of-fit or contingency table test.
#[derive(Clone, Debug, PartialEq)]
pub struct ChiSquareResult {
    pub chi2_stat: f64,
    pub df: f64,
    pub p_value: f64,
    pub cramers_v: Option<f64>,
}

/// Chi-square goodness-of-fit test comparing `observed` counts against strictly positive `expected` counts.
pub fn chi_square_goodness_of_fit(observed: &[f64], expected: &[f64]) -> Result<ChiSquareResult> {
    validate_finite_slice(observed, "observed")?;
    validate_finite_slice(expected, "expected")?;
    if observed.len() != expected.len() || observed.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "chi_square_goodness_of_fit requires matching lengths >= 2".into(),
        ));
    }
    let mut stat = 0.0;
    for (i, (&o, &e)) in observed.iter().zip(expected.iter()).enumerate() {
        if o < 0.0 || e <= 0.0 {
            return Err(HeyHoError::InvalidFormat(format!(
                "chi_square_goodness_of_fit invalid counts at index {i}: observed={o}, expected={e}"
            )));
        }
        let d = o - e;
        stat += (d * d) / e;
    }
    let df = (observed.len() - 1) as f64;
    let p_value = chi_square_sf(stat, df);
    Ok(ChiSquareResult {
        chi2_stat: stat,
        df,
        p_value,
        cramers_v: None,
    })
}

/// Pearson Chi-square test of independence on an `r x c` contingency table (`r >= 2, c >= 2`).
pub fn chi_square_contingency(table: &[Vec<f64>]) -> Result<ChiSquareResult> {
    let r = table.len();
    if r < 2 {
        return Err(HeyHoError::InvalidFormat(
            "chi_square_contingency requires at least 2 rows".into(),
        ));
    }
    let c = table[0].len();
    if c < 2 {
        return Err(HeyHoError::InvalidFormat(
            "chi_square_contingency requires at least 2 columns".into(),
        ));
    }
    let mut row_sums = vec![0.0; r];
    let mut col_sums = vec![0.0; c];
    let mut total = 0.0;
    for (i, row) in table.iter().enumerate() {
        if row.len() != c {
            return Err(HeyHoError::InvalidFormat(
                "chi_square_contingency requires a rectangular matrix".into(),
            ));
        }
        validate_finite_slice(row, &format!("table[{i}]"))?;
        for (j, &v) in row.iter().enumerate() {
            if v < 0.0 {
                return Err(HeyHoError::InvalidFormat(format!(
                    "chi_square_contingency negative cell ({i},{j}): {v}"
                )));
            }
            row_sums[i] += v;
            col_sums[j] += v;
            total += v;
        }
    }
    if total <= 0.0 || row_sums.iter().any(|&s| s <= 0.0) || col_sums.iter().any(|&s| s <= 0.0) {
        return Err(HeyHoError::InvalidFormat(
            "chi_square_contingency requires strictly positive row and column margins".into(),
        ));
    }
    let mut stat = 0.0;
    for i in 0..r {
        for j in 0..c {
            let exp = row_sums[i] * col_sums[j] / total;
            let d = table[i][j] - exp;
            stat += (d * d) / exp;
        }
    }
    let df = ((r - 1) * (c - 1)) as f64;
    let p_value = chi_square_sf(stat, df);
    let min_dim = (r.min(c) - 1) as f64;
    let cramers_v = (stat / (total * min_dim)).sqrt();
    Ok(ChiSquareResult {
        chi2_stat: stat,
        df,
        p_value,
        cramers_v: Some(cramers_v),
    })
}

/// Result of Fisher's exact test on a 2x2 contingency table `[[a, b], [c, d]]`.
#[derive(Clone, Debug, PartialEq)]
pub struct FisherExactResult {
    pub p_two_sided: f64,
    pub p_less: f64,
    pub p_greater: f64,
    pub odds_ratio: Option<f64>,
}

/// Exact two-sided and one-sided Fisher test for a 2x2 table `[[a, b], [c, d]]`.
pub fn fisher_exact_2x2(a: u64, b: u64, c: u64, d: u64) -> Result<FisherExactResult> {
    let r1 = a
        .checked_add(b)
        .ok_or_else(|| HeyHoError::InvalidFormat("count overflow".into()))?;
    let r2 = c
        .checked_add(d)
        .ok_or_else(|| HeyHoError::InvalidFormat("count overflow".into()))?;
    let c1 = a
        .checked_add(c)
        .ok_or_else(|| HeyHoError::InvalidFormat("count overflow".into()))?;
    let n = r1
        .checked_add(r2)
        .ok_or_else(|| HeyHoError::InvalidFormat("count overflow".into()))?;
    if n == 0 {
        return Err(HeyHoError::InvalidFormat(
            "fisher_exact_2x2 requires positive total count".into(),
        ));
    }

    let k_min = r1.saturating_add(c1).saturating_sub(n);
    let k_max = r1.min(c1);
    let denom = ln_choose(n, c1);
    let hypergeom_p = |k: u64| -> f64 { (ln_choose(r1, k) + ln_choose(r2, c1 - k) - denom).exp() };

    let p_obs = hypergeom_p(a);
    let threshold = p_obs * (1.0 + 1e-12);
    let mut p_two_sided = 0.0;
    let mut p_less = 0.0;
    let mut p_greater = 0.0;
    for k in k_min..=k_max {
        let pk = hypergeom_p(k);
        if pk <= threshold {
            p_two_sided += pk;
        }
        if k <= a {
            p_less += pk;
        }
        if k >= a {
            p_greater += pk;
        }
    }
    let odds_ratio = if b == 0 || c == 0 {
        None
    } else {
        Some((a as f64 * d as f64) / (b as f64 * c as f64))
    };

    Ok(FisherExactResult {
        p_two_sided: p_two_sided.clamp(0.0, 1.0),
        p_less: p_less.clamp(0.0, 1.0),
        p_greater: p_greater.clamp(0.0, 1.0),
        odds_ratio,
    })
}

// ---------------------------------------------------------------------------
// Correlation & Regression
// ---------------------------------------------------------------------------

/// Result of a Pearson `r` or Spearman `rho` correlation analysis.
#[derive(Clone, Debug, PartialEq)]
pub struct CorrelationResult {
    pub coefficient: f64,
    pub t_stat: f64,
    pub df: f64,
    pub p_value: f64,
    pub n: usize,
}

/// Pearson product-moment correlation `r` with exact two-tailed Student-t p-value.
pub fn pearson_correlation(x: &[f64], y: &[f64]) -> Result<CorrelationResult> {
    validate_finite_slice(x, "x")?;
    validate_finite_slice(y, "y")?;
    if x.len() != y.len() || x.len() < 3 {
        return Err(HeyHoError::InvalidFormat(
            "pearson_correlation requires equal-length slices with n >= 3".into(),
        ));
    }
    let n = x.len();
    let nf = n as f64;
    let mx = x.iter().sum::<f64>() / nf;
    let my = y.iter().sum::<f64>() / nf;
    let mut sxy = 0.0;
    let mut sxx = 0.0;
    let mut syy = 0.0;
    for (&xi, &yi) in x.iter().zip(y.iter()) {
        let dx = xi - mx;
        let dy = yi - my;
        sxy += dx * dy;
        sxx += dx * dx;
        syy += dy * dy;
    }
    if sxx == 0.0 || syy == 0.0 {
        return Err(HeyHoError::InvalidFormat(
            "pearson_correlation is undefined when either variable has zero variance".into(),
        ));
    }
    let r = (sxy / (sxx * syy).sqrt()).clamp(-1.0, 1.0);
    let df = (n - 2) as f64;
    let (t_stat, p_value) = if (1.0 - r * r).abs() <= 1e-15 {
        (f64::INFINITY.copysign(r), 0.0)
    } else {
        let t = r * (df / (1.0 - r * r)).sqrt();
        (t, student_t_two_tailed_p(t, df))
    };
    Ok(CorrelationResult {
        coefficient: r,
        t_stat,
        df,
        p_value,
        n,
    })
}

/// Spearman rank-order correlation `rho` with tie-aware average ranks.
pub fn spearman_correlation(x: &[f64], y: &[f64]) -> Result<CorrelationResult> {
    validate_finite_slice(x, "x")?;
    validate_finite_slice(y, "y")?;
    if x.len() != y.len() || x.len() < 3 {
        return Err(HeyHoError::InvalidFormat(
            "spearman_correlation requires equal-length slices with n >= 3".into(),
        ));
    }
    let (rx, _) = average_ranks_with_ties(x);
    let (ry, _) = average_ranks_with_ties(y);
    pearson_correlation(&rx, &ry)
}

/// Result of Ordinary Least Squares (simple or multiple) linear regression.
#[derive(Clone, Debug, PartialEq)]
pub struct OlsResult {
    pub coefficients: Vec<f64>,
    pub std_errors: Vec<f64>,
    pub t_stats: Vec<f64>,
    pub p_values: Vec<f64>,
    pub r_squared: f64,
    pub adj_r_squared: f64,
    pub residual_std_error: f64,
    pub f_stat: Option<f64>,
    pub f_p_value: Option<f64>,
    pub df_resid: f64,
    pub fitted: Vec<f64>,
    pub residuals: Vec<f64>,
}

/// Simple OLS linear regression `y = b0 + b1 * x`.
pub fn ols_simple(x: &[f64], y: &[f64]) -> Result<OlsResult> {
    validate_finite_slice(x, "x")?;
    validate_finite_slice(y, "y")?;
    if x.len() != y.len() || x.len() < 3 {
        return Err(HeyHoError::InvalidFormat(
            "ols_simple requires equal-length slices with n >= 3".into(),
        ));
    }
    let design: Vec<Vec<f64>> = x.iter().map(|&v| vec![v]).collect();
    ols_multiple(&design, y, true)
}

/// Multiple OLS regression using Householder QR decomposition for numerical stability.
/// When `add_intercept` is `true`, column 0 of the returned `coefficients` is the intercept.
pub fn ols_multiple(x_features: &[Vec<f64>], y: &[f64], add_intercept: bool) -> Result<OlsResult> {
    validate_finite_slice(y, "y")?;
    let n = y.len();
    if x_features.len() != n || n < 2 {
        return Err(HeyHoError::InvalidFormat(
            "ols_multiple requires matching row count >= 2".into(),
        ));
    }
    let raw_p = x_features[0].len();
    if raw_p == 0 && !add_intercept {
        return Err(HeyHoError::InvalidFormat(
            "ols_multiple requires at least one predictor or intercept".into(),
        ));
    }
    for (i, row) in x_features.iter().enumerate() {
        if row.len() != raw_p {
            return Err(HeyHoError::InvalidFormat(
                "ols_multiple requires rectangular feature matrix".into(),
            ));
        }
        validate_finite_slice(row, &format!("x[{i}]"))?;
    }
    let p = raw_p + usize::from(add_intercept);
    if n <= p {
        return Err(HeyHoError::InvalidFormat(format!(
            "ols_multiple requires n ({n}) > p ({p}) for inference"
        )));
    }

    let mut a = vec![vec![0.0; n]; p];
    for i in 0..n {
        let mut col = 0;
        if add_intercept {
            a[0][i] = 1.0;
            col = 1;
        }
        for j in 0..raw_p {
            a[col + j][i] = x_features[i][j];
        }
    }
    let mut qty = y.to_vec();

    for k in 0..p {
        let mut norm_sq = 0.0;
        for i in k..n {
            norm_sq += a[k][i] * a[k][i];
        }
        let norm = norm_sq.sqrt();
        if norm < 1e-12 {
            return Err(HeyHoError::InvalidFormat(
                "ols_multiple design matrix is rank-deficient / collinear".into(),
            ));
        }
        let alpha = if a[k][k] >= 0.0 { -norm } else { norm };
        let mut v = vec![0.0; n - k];
        v[0] = a[k][k] - alpha;
        for i in (k + 1)..n {
            v[i - k] = a[k][i];
        }
        let v_norm_sq: f64 = v.iter().map(|&val| val * val).sum();
        if v_norm_sq < 1e-30 {
            continue;
        }
        for j in k..p {
            let mut dot = 0.0;
            for i in k..n {
                dot += v[i - k] * a[j][i];
            }
            let scale = 2.0 * dot / v_norm_sq;
            for i in k..n {
                a[j][i] -= scale * v[i - k];
            }
        }
        let mut dot_y = 0.0;
        for i in k..n {
            dot_y += v[i - k] * qty[i];
        }
        let scale_y = 2.0 * dot_y / v_norm_sq;
        for i in k..n {
            qty[i] -= scale_y * v[i - k];
        }
    }

    let mut beta = vec![0.0; p];
    for k in (0..p).rev() {
        if a[k][k].abs() < 1e-12 {
            return Err(HeyHoError::InvalidFormat(
                "ols_multiple singular R matrix".into(),
            ));
        }
        let mut sum = qty[k];
        for j in (k + 1)..p {
            sum -= a[j][k] * beta[j];
        }
        beta[k] = sum / a[k][k];
    }

    let mut r_inv = vec![vec![0.0; p]; p];
    for col in 0..p {
        for row in (0..=col).rev() {
            let mut s = if row == col { 1.0 } else { 0.0 };
            for k in (row + 1)..=col {
                s -= a[k][row] * r_inv[k][col];
            }
            r_inv[row][col] = s / a[row][row];
        }
    }

    let mut fitted = Vec::with_capacity(n);
    let mut residuals = Vec::with_capacity(n);
    let mut rss = 0.0;
    for i in 0..n {
        let mut yhat = 0.0;
        let mut col = 0;
        if add_intercept {
            yhat += beta[0];
            col = 1;
        }
        for j in 0..raw_p {
            yhat += beta[col + j] * x_features[i][j];
        }
        let res = y[i] - yhat;
        rss += res * res;
        fitted.push(yhat);
        residuals.push(res);
    }

    let df_resid = (n - p) as f64;
    let mse = rss / df_resid;
    let residual_std_error = mse.sqrt();

    let mut std_errors = Vec::with_capacity(p);
    let mut t_stats = Vec::with_capacity(p);
    let mut p_values = Vec::with_capacity(p);
    for j in 0..p {
        let xtx_inv_jj: f64 = r_inv[j].iter().map(|&v| v * v).sum();
        let se = (mse * xtx_inv_jj).max(0.0).sqrt();
        std_errors.push(se);
        if se == 0.0 {
            if beta[j] == 0.0 {
                t_stats.push(0.0);
                p_values.push(1.0);
            } else {
                t_stats.push(f64::INFINITY.copysign(beta[j]));
                p_values.push(0.0);
            }
        } else {
            let t = beta[j] / se;
            t_stats.push(t);
            p_values.push(student_t_two_tailed_p(t, df_resid));
        }
    }

    let y_mean = y.iter().sum::<f64>() / n as f64;
    let tss: f64 = if add_intercept {
        y.iter().map(|&yi| (yi - y_mean) * (yi - y_mean)).sum()
    } else {
        y.iter().map(|&yi| yi * yi).sum()
    };
    let r_squared = if tss > 0.0 {
        (1.0 - rss / tss).clamp(0.0, 1.0)
    } else if rss == 0.0 {
        1.0
    } else {
        0.0
    };
    let df_tot = if add_intercept {
        (n - 1) as f64
    } else {
        n as f64
    };
    let adj_r_squared = 1.0 - (1.0 - r_squared) * (df_tot / df_resid);

    let (f_stat, f_p_value) = if add_intercept && p > 1 && mse > 0.0 {
        let df1 = (p - 1) as f64;
        let msr = ((tss - rss).max(0.0)) / df1;
        let f = msr / mse;
        (Some(f), Some(f_dist_sf(f, df1, df_resid)))
    } else {
        (None, None)
    };

    Ok(OlsResult {
        coefficients: beta,
        std_errors,
        t_stats,
        p_values,
        r_squared,
        adj_r_squared,
        residual_std_error,
        f_stat,
        f_p_value,
        df_resid,
        fitted,
        residuals,
    })
}

/// Result of binary logistic regression fitted via damped Iteratively Reweighted Least Squares (IRLS).
#[derive(Clone, Debug, PartialEq)]
pub struct LogisticResult {
    pub coefficients: Vec<f64>,
    pub std_errors: Vec<f64>,
    pub z_stats: Vec<f64>,
    pub p_values: Vec<f64>,
    pub log_likelihood: f64,
    pub null_log_likelihood: f64,
    pub aic: f64,
    pub mcfadden_r2: f64,
    pub iterations: usize,
    pub converged: bool,
    pub predicted_probs: Vec<f64>,
}

fn solve_symmetric_system(mut mat: Vec<Vec<f64>>, mut rhs: Vec<f64>) -> Result<Vec<f64>> {
    let n = rhs.len();
    for k in 0..n {
        let mut piv = k;
        let mut max_v = mat[k][k].abs();
        for i in (k + 1)..n {
            if mat[i][k].abs() > max_v {
                max_v = mat[i][k].abs();
                piv = i;
            }
        }
        if max_v < 1e-13 {
            return Err(HeyHoError::InvalidFormat(
                "singular Hessian/information matrix in logistic regression".into(),
            ));
        }
        if piv != k {
            mat.swap(k, piv);
            rhs.swap(k, piv);
        }
        let diag = mat[k][k];
        for i in (k + 1)..n {
            let factor = mat[i][k] / diag;
            for j in k..n {
                mat[i][j] -= factor * mat[k][j];
            }
            rhs[i] -= factor * rhs[k];
        }
    }
    let mut x = vec![0.0; n];
    for i in (0..n).rev() {
        let mut s = rhs[i];
        for j in (i + 1)..n {
            s -= mat[i][j] * x[j];
        }
        x[i] = s / mat[i][i];
    }
    Ok(x)
}

fn invert_small_matrix(mat: &[Vec<f64>]) -> Result<Vec<Vec<f64>>> {
    let n = mat.len();
    let mut inv = vec![vec![0.0; n]; n];
    for j in 0..n {
        let mut e = vec![0.0; n];
        e[j] = 1.0;
        let col = solve_symmetric_system(mat.to_vec(), e)?;
        for i in 0..n {
            inv[i][j] = col[i];
        }
    }
    Ok(inv)
}

fn sigmoid(z: f64) -> f64 {
    let zc = z.clamp(-35.0, 35.0);
    if zc >= 0.0 {
        1.0 / (1.0 + (-zc).exp())
    } else {
        let ez = zc.exp();
        ez / (1.0 + ez)
    }
}

/// Binary logistic regression via Iteratively Reweighted Least Squares (IRLS) with backtracking line search.
pub fn logistic_regression_irls(
    x_features: &[Vec<f64>],
    y: &[f64],
    add_intercept: bool,
    max_iter: usize,
    tol: f64,
) -> Result<LogisticResult> {
    validate_finite_slice(y, "y")?;
    validate_finite_scalar(tol, "tol")?;
    if tol <= 0.0 || max_iter == 0 {
        return Err(HeyHoError::InvalidFormat(
            "logistic_regression_irls requires tol > 0 and max_iter >= 1".into(),
        ));
    }
    let n = y.len();
    if x_features.len() != n || n < 3 {
        return Err(HeyHoError::InvalidFormat(
            "logistic_regression_irls requires matching row count >= 3".into(),
        ));
    }
    let mut n_pos = 0usize;
    for (i, &yi) in y.iter().enumerate() {
        if yi != 0.0 && yi != 1.0 {
            return Err(HeyHoError::InvalidFormat(format!(
                "logistic_regression_irls requires binary y in {{0, 1}}, got y[{i}] = {yi}"
            )));
        }
        if yi == 1.0 {
            n_pos += 1;
        }
    }
    if n_pos == 0 || n_pos == n {
        return Err(HeyHoError::InvalidFormat(
            "logistic_regression_irls requires both class 0 and class 1 observations".into(),
        ));
    }
    let raw_p = x_features[0].len();
    for (i, row) in x_features.iter().enumerate() {
        if row.len() != raw_p {
            return Err(HeyHoError::InvalidFormat(
                "logistic_regression_irls requires rectangular feature matrix".into(),
            ));
        }
        validate_finite_slice(row, &format!("x[{i}]"))?;
    }
    let p = raw_p + usize::from(add_intercept);
    if p == 0 || n <= p {
        return Err(HeyHoError::InvalidFormat(format!(
            "logistic_regression_irls requires n ({n}) > p ({p}) >= 1"
        )));
    }

    let mut x_mat = Vec::with_capacity(n);
    for row in x_features {
        let mut r = Vec::with_capacity(p);
        if add_intercept {
            r.push(1.0);
        }
        r.extend_from_slice(row);
        x_mat.push(r);
    }

    let p_bar = n_pos as f64 / n as f64;
    let null_ll = (n_pos as f64) * p_bar.ln() + ((n - n_pos) as f64) * (1.0 - p_bar).ln();

    let mut beta = vec![0.0; p];
    if add_intercept {
        beta[0] = (p_bar / (1.0 - p_bar)).ln();
    }

    let eval_ll = |b: &[f64]| -> (f64, Vec<f64>) {
        let mut ll = 0.0;
        let mut probs = Vec::with_capacity(n);
        for i in 0..n {
            let eta: f64 = x_mat[i].iter().zip(b.iter()).map(|(&a, &c)| a * c).sum();
            let pr = sigmoid(eta).clamp(1e-15, 1.0 - 1e-15);
            ll += y[i] * pr.ln() + (1.0 - y[i]) * (1.0 - pr).ln();
            probs.push(pr);
        }
        (ll, probs)
    };

    let (mut curr_ll, mut probs) = eval_ll(&beta);
    let mut converged = false;
    let mut iters = 0;

    for iter in 1..=max_iter {
        iters = iter;
        let mut grad = vec![0.0; p];
        let mut fisher = vec![vec![0.0; p]; p];
        for i in 0..n {
            let pr = probs[i];
            let w = (pr * (1.0 - pr)).max(1e-12);
            let diff = y[i] - pr;
            for j in 0..p {
                let xij = x_mat[i][j];
                grad[j] += xij * diff;
                let wxij = w * xij;
                for k in j..p {
                    fisher[j][k] += wxij * x_mat[i][k];
                }
            }
        }
        for j in 0..p {
            for k in 0..j {
                fisher[j][k] = fisher[k][j];
            }
        }

        let delta = solve_symmetric_system(fisher, grad)?;
        let mut step = 1.0;
        let mut accepted = false;
        let mut next_beta = beta.clone();
        for _ in 0..16 {
            for j in 0..p {
                next_beta[j] = beta[j] + step * delta[j];
            }
            let (cand_ll, cand_probs) = eval_ll(&next_beta);
            if cand_ll >= curr_ll - 1e-12 {
                beta = next_beta.clone();
                curr_ll = cand_ll;
                probs = cand_probs;
                accepted = true;
                break;
            }
            step *= 0.5;
        }
        let max_step = delta
            .iter()
            .map(|d| (d * step).abs())
            .fold(0.0_f64, f64::max);
        if !accepted || max_step < tol {
            converged = true;
            break;
        }
    }

    let mut fisher_final = vec![vec![0.0; p]; p];
    for i in 0..n {
        let w = (probs[i] * (1.0 - probs[i])).max(1e-12);
        for j in 0..p {
            let wxij = w * x_mat[i][j];
            for k in j..p {
                fisher_final[j][k] += wxij * x_mat[i][k];
            }
        }
    }
    for j in 0..p {
        for k in 0..j {
            fisher_final[j][k] = fisher_final[k][j];
        }
    }

    let cov = invert_small_matrix(&fisher_final)?;
    let mut std_errors = Vec::with_capacity(p);
    let mut z_stats = Vec::with_capacity(p);
    let mut p_values = Vec::with_capacity(p);
    for j in 0..p {
        let se = cov[j][j].max(0.0).sqrt();
        std_errors.push(se);
        let z = if se > 0.0 { beta[j] / se } else { 0.0 };
        z_stats.push(z);
        p_values.push(normal_two_tailed_p(z));
    }

    let aic = 2.0 * (p as f64) - 2.0 * curr_ll;
    let mcfadden_r2 = if null_ll.abs() > 0.0 {
        1.0 - curr_ll / null_ll
    } else {
        0.0
    };

    Ok(LogisticResult {
        coefficients: beta,
        std_errors,
        z_stats,
        p_values,
        log_likelihood: curr_ll,
        null_log_likelihood: null_ll,
        aic,
        mcfadden_r2,
        iterations: iters,
        converged,
        predicted_probs: probs,
    })
}

// ---------------------------------------------------------------------------
// Clinical & Bioinformatics Rigor: CIs, Bootstrap, Multiple Testing, Survival,
// Discrimination & Calibration
// ---------------------------------------------------------------------------

/// Point estimate with lower and upper confidence bounds.
#[derive(Clone, Debug, PartialEq)]
pub struct ConfidenceInterval {
    pub estimate: f64,
    pub lower: f64,
    pub upper: f64,
    pub confidence: f64,
}

/// Exact Clopper-Pearson binomial confidence interval for `k` successes out of `n` trials.
pub fn clopper_pearson_ci(k: u64, n: u64, confidence: f64) -> Result<ConfidenceInterval> {
    validate_confidence(confidence)?;
    if n == 0 || k > n {
        return Err(HeyHoError::InvalidFormat(format!(
            "clopper_pearson_ci requires 0 <= k <= n and n >= 1, got k={k}, n={n}"
        )));
    }
    let alpha = 1.0 - confidence;
    let lower = if k == 0 {
        0.0
    } else {
        beta_quantile(k as f64, (n - k + 1) as f64, 0.5 * alpha)
    };
    let upper = if k == n {
        1.0
    } else {
        beta_quantile((k + 1) as f64, (n - k) as f64, 1.0 - 0.5 * alpha)
    };
    Ok(ConfidenceInterval {
        estimate: k as f64 / n as f64,
        lower,
        upper,
        confidence,
    })
}

/// Wilson score binomial confidence interval for `k` successes out of `n` trials.
pub fn wilson_score_ci(k: u64, n: u64, confidence: f64) -> Result<ConfidenceInterval> {
    validate_confidence(confidence)?;
    if n == 0 || k > n {
        return Err(HeyHoError::InvalidFormat(format!(
            "wilson_score_ci requires 0 <= k <= n and n >= 1, got k={k}, n={n}"
        )));
    }
    let nf = n as f64;
    let p = k as f64 / nf;
    let z = normal_quantile(1.0 - 0.5 * (1.0 - confidence));
    let z2 = z * z;
    let denom = 1.0 + z2 / nf;
    let center = (p + z2 / (2.0 * nf)) / denom;
    let half = (z / denom) * ((p * (1.0 - p)) / nf + z2 / (4.0 * nf * nf)).sqrt();
    Ok(ConfidenceInterval {
        estimate: p,
        lower: (center - half).clamp(0.0, 1.0),
        upper: (center + half).clamp(0.0, 1.0),
        confidence,
    })
}

/// Deterministic SplitMix64 PRNG for reproducible resampling without external crates.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_index(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

/// Result of deterministic seeded patient/cluster bootstrap confidence interval estimation.
#[derive(Clone, Debug, PartialEq)]
pub struct BootstrapCiResult {
    pub estimate: f64,
    pub bootstrap_mean: f64,
    pub bootstrap_se: f64,
    pub lower: f64,
    pub upper: f64,
    pub confidence: f64,
    pub n_resamples: usize,
    pub n_clusters: usize,
    pub seed: u64,
}

/// Deterministic patient/cluster bootstrap CI: resamples entire clusters (e.g., patients
/// or families) with replacement to preserve intra-patient correlation structure.
pub fn cluster_bootstrap_ci<F>(
    clusters: &[&[f64]],
    mut stat_fn: F,
    n_resamples: usize,
    confidence: f64,
    seed: u64,
) -> Result<BootstrapCiResult>
where
    F: FnMut(&[f64]) -> f64,
{
    validate_confidence(confidence)?;
    if clusters.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "cluster_bootstrap_ci requires at least 1 cluster".into(),
        ));
    }
    if n_resamples < 10 {
        return Err(HeyHoError::InvalidFormat(
            "cluster_bootstrap_ci requires n_resamples >= 10".into(),
        ));
    }
    let mut pooled = Vec::new();
    for (idx, c) in clusters.iter().enumerate() {
        if c.is_empty() {
            return Err(HeyHoError::InvalidFormat(format!(
                "cluster_bootstrap_ci cluster[{idx}] is empty"
            )));
        }
        validate_finite_slice(c, &format!("cluster[{idx}]"))?;
        pooled.extend_from_slice(c);
    }

    let estimate = stat_fn(&pooled);
    validate_finite_scalar(estimate, "point_estimate")?;

    let k = clusters.len();
    let mut rng = SplitMix64::new(seed);
    let mut boot_vals = Vec::with_capacity(n_resamples);
    let mut sample_buf = Vec::with_capacity(pooled.len());

    for r in 0..n_resamples {
        sample_buf.clear();
        for _ in 0..k {
            let pick = rng.next_index(k);
            sample_buf.extend_from_slice(clusters[pick]);
        }
        let val = stat_fn(&sample_buf);
        if !val.is_finite() {
            return Err(HeyHoError::InvalidFormat(format!(
                "cluster_bootstrap_ci resample {r} yielded non-finite statistic ({val})"
            )));
        }
        boot_vals.push(val);
    }

    let (boot_mean, boot_var) = sample_mean_var(&boot_vals);
    boot_vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let alpha = 1.0 - confidence;
    let lower = quantile_sorted(&boot_vals, 0.5 * alpha);
    let upper = quantile_sorted(&boot_vals, 1.0 - 0.5 * alpha);

    Ok(BootstrapCiResult {
        estimate,
        bootstrap_mean: boot_mean,
        bootstrap_se: boot_var.sqrt(),
        lower,
        upper,
        confidence,
        n_resamples,
        n_clusters: k,
        seed,
    })
}

/// Benjamini-Hochberg False Discovery Rate (FDR) adjusted q-values.
pub fn benjamini_hochberg(p_values: &[f64]) -> Result<Vec<f64>> {
    validate_finite_slice(p_values, "p_values")?;
    for (i, &p) in p_values.iter().enumerate() {
        if !(0.0..=1.0).contains(&p) {
            return Err(HeyHoError::InvalidFormat(format!(
                "benjamini_hochberg p_values[{i}] out of [0, 1]: {p}"
            )));
        }
    }
    let m = p_values.len();
    if m == 0 {
        return Ok(Vec::new());
    }
    let mut order: Vec<usize> = (0..m).collect();
    order.sort_by(|&a, &b| p_values[a].partial_cmp(&p_values[b]).unwrap_or(Ordering::Equal));

    let mut adj_sorted = vec![0.0; m];
    let mf = m as f64;
    let mut running_min = 1.0_f64;
    for rank_rev in (0..m).rev() {
        let raw = p_values[order[rank_rev]] * mf / ((rank_rev + 1) as f64);
        running_min = running_min.min(raw).clamp(0.0, 1.0);
        adj_sorted[rank_rev] = running_min;
    }

    let mut out = vec![0.0; m];
    for (pos, &orig_idx) in order.iter().enumerate() {
        out[orig_idx] = adj_sorted[pos];
    }
    Ok(out)
}

/// Holm-Bonferroni step-down Family-Wise Error Rate (FWER) adjusted p-values.
pub fn holm_bonferroni(p_values: &[f64]) -> Result<Vec<f64>> {
    validate_finite_slice(p_values, "p_values")?;
    for (i, &p) in p_values.iter().enumerate() {
        if !(0.0..=1.0).contains(&p) {
            return Err(HeyHoError::InvalidFormat(format!(
                "holm_bonferroni p_values[{i}] out of [0, 1]: {p}"
            )));
        }
    }
    let m = p_values.len();
    if m == 0 {
        return Ok(Vec::new());
    }
    let mut order: Vec<usize> = (0..m).collect();
    order.sort_by(|&a, &b| p_values[a].partial_cmp(&p_values[b]).unwrap_or(Ordering::Equal));

    let mut adj_sorted = vec![0.0; m];
    let mut running_max = 0.0_f64;
    for rank in 0..m {
        let raw = p_values[order[rank]] * ((m - rank) as f64);
        running_max = running_max.max(raw).clamp(0.0, 1.0);
        adj_sorted[rank] = running_max;
    }

    let mut out = vec![0.0; m];
    for (pos, &orig_idx) in order.iter().enumerate() {
        out[orig_idx] = adj_sorted[pos];
    }
    Ok(out)
}

/// One time-step in a Kaplan-Meier survival estimate.
#[derive(Clone, Debug, PartialEq)]
pub struct KaplanMeierStep {
    pub time: f64,
    pub at_risk: usize,
    pub events: usize,
    pub censored: usize,
    pub survival: f64,
    pub std_error: f64,
    pub ci_lower: f64,
    pub ci_upper: f64,
}

/// Kaplan-Meier product-limit survival curve.
#[derive(Clone, Debug, PartialEq)]
pub struct KaplanMeierCurve {
    pub steps: Vec<KaplanMeierStep>,
    pub median_survival: Option<f64>,
    pub n_subjects: usize,
    pub total_events: usize,
}

/// Computes the Kaplan-Meier survival curve with Greenwood standard errors and 95% confidence bounds.
pub fn kaplan_meier(times: &[f64], events: &[bool]) -> Result<KaplanMeierCurve> {
    validate_finite_slice(times, "times")?;
    if times.len() != events.len() || times.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "kaplan_meier requires non-empty equal-length times and events".into(),
        ));
    }
    for (i, &t) in times.iter().enumerate() {
        if t < 0.0 {
            return Err(HeyHoError::InvalidFormat(format!(
                "kaplan_meier negative time at index {i}: {t}"
            )));
        }
    }

    let mut pairs: Vec<(f64, bool)> = times.iter().copied().zip(events.iter().copied()).collect();
    pairs.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal));

    let n_subjects = pairs.len();
    let total_events = pairs.iter().filter(|p| p.1).count();
    let mut at_risk = n_subjects;
    let mut surv = 1.0_f64;
    let mut greenwood_sum = 0.0_f64;
    let z95 = normal_quantile(0.975);
    let mut steps = Vec::new();
    let mut median_survival = None;

    let mut i = 0;
    while i < n_subjects {
        let t = pairs[i].0;
        let mut d = 0usize;
        let mut c = 0usize;
        while i < n_subjects && pairs[i].0 == t {
            if pairs[i].1 {
                d += 1;
            } else {
                c += 1;
            }
            i += 1;
        }
        if d > 0 {
            let n_f = at_risk as f64;
            let d_f = d as f64;
            surv *= 1.0 - d_f / n_f;
            if at_risk > d {
                greenwood_sum += d_f / (n_f * (n_f - d_f));
            }
            let se = surv * greenwood_sum.sqrt();
            let ci_lower = (surv - z95 * se).clamp(0.0, 1.0);
            let ci_upper = (surv + z95 * se).clamp(0.0, 1.0);
            if median_survival.is_none() && surv <= 0.5 {
                median_survival = Some(t);
            }
            steps.push(KaplanMeierStep {
                time: t,
                at_risk,
                events: d,
                censored: c,
                survival: surv,
                std_error: se,
                ci_lower,
                ci_upper,
            });
        }
        at_risk -= d + c;
    }

    Ok(KaplanMeierCurve {
        steps,
        median_survival,
        n_subjects,
        total_events,
    })
}

/// Result of a two-group Mantel-Haenszel log-rank test.
#[derive(Clone, Debug, PartialEq)]
pub struct LogRankResult {
    pub chi2_stat: f64,
    pub df: f64,
    pub p_value: f64,
    pub observed_a: f64,
    pub expected_a: f64,
    pub observed_b: f64,
    pub expected_b: f64,
}

/// Two-group Mantel-Haenszel log-rank survival test.
pub fn log_rank_test(
    times_a: &[f64],
    events_a: &[bool],
    times_b: &[f64],
    events_b: &[bool],
) -> Result<LogRankResult> {
    validate_finite_slice(times_a, "times_a")?;
    validate_finite_slice(times_b, "times_b")?;
    if times_a.len() != events_a.len()
        || times_b.len() != events_b.len()
        || times_a.is_empty()
        || times_b.is_empty()
    {
        return Err(HeyHoError::InvalidFormat(
            "log_rank_test requires non-empty matched slices for both groups".into(),
        ));
    }
    if times_a.iter().chain(times_b.iter()).any(|&t| t < 0.0) {
        return Err(HeyHoError::InvalidFormat(
            "log_rank_test requires non-negative survival times".into(),
        ));
    }

    let mut all_event_times: Vec<f64> = times_a
        .iter()
        .zip(events_a.iter())
        .filter_map(|(&t, &e)| e.then_some(t))
        .chain(
            times_b
                .iter()
                .zip(events_b.iter())
                .filter_map(|(&t, &e)| e.then_some(t)),
        )
        .collect();
    all_event_times.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    all_event_times.dedup();

    let mut obs_a = 0.0;
    let mut exp_a = 0.0;
    let mut obs_b = 0.0;
    let mut exp_b = 0.0;
    let mut var_sum = 0.0;

    for &t in &all_event_times {
        let n1 = times_a.iter().filter(|&&x| x >= t).count() as f64;
        let n2 = times_b.iter().filter(|&&x| x >= t).count() as f64;
        let d1 = times_a
            .iter()
            .zip(events_a.iter())
            .filter(|&(&x, &e)| e && x == t)
            .count() as f64;
        let d2 = times_b
            .iter()
            .zip(events_b.iter())
            .filter(|&(&x, &e)| e && x == t)
            .count() as f64;
        let n = n1 + n2;
        let d = d1 + d2;
        if n <= 0.0 {
            continue;
        }
        let e1 = n1 * d / n;
        let e2 = n2 * d / n;
        obs_a += d1;
        exp_a += e1;
        obs_b += d2;
        exp_b += e2;
        if n > 1.0 {
            var_sum += (n1 * n2 * d * (n - d)) / (n * n * (n - 1.0));
        }
    }

    let (chi2_stat, p_value) = if var_sum > 0.0 {
        let stat = (obs_a - exp_a) * (obs_a - exp_a) / var_sum;
        (stat, chi_square_sf(stat, 1.0))
    } else {
        (0.0, 1.0)
    };

    Ok(LogRankResult {
        chi2_stat,
        df: 1.0,
        p_value,
        observed_a: obs_a,
        expected_a: exp_a,
        observed_b: obs_b,
        expected_b: exp_b,
    })
}

/// Empirical Receiver Operating Characteristic (ROC) curve and AUC.
#[derive(Clone, Debug, PartialEq)]
pub struct RocResult {
    pub auc: f64,
    pub fpr: Vec<f64>,
    pub tpr: Vec<f64>,
    pub thresholds: Vec<f64>,
}

/// Computes empirical ROC curve and exact tie-aware trapezoidal ROC-AUC (zero fabrication).
pub fn roc_auc(y_true: &[bool], y_score: &[f64]) -> Result<RocResult> {
    validate_finite_slice(y_score, "y_score")?;
    if y_true.len() != y_score.len() || y_true.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "roc_auc requires matched slices of length >= 2".into(),
        ));
    }
    let n_pos = y_true.iter().filter(|&&y| y).count();
    let n_neg = y_true.len() - n_pos;
    if n_pos == 0 || n_neg == 0 {
        return Err(HeyHoError::InvalidFormat(
            "roc_auc requires at least one positive and one negative example".into(),
        ));
    }

    let mut order: Vec<usize> = (0..y_true.len()).collect();
    order.sort_by(|&a, &b| y_score[b].partial_cmp(&y_score[a]).unwrap_or(Ordering::Equal));

    let mut fpr = vec![0.0];
    let mut tpr = vec![0.0];
    let mut thresholds = vec![f64::INFINITY];
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut i = 0;
    while i < order.len() {
        let score = y_score[order[i]];
        while i < order.len() && y_score[order[i]] == score {
            if y_true[order[i]] {
                tp += 1;
            } else {
                fp += 1;
            }
            i += 1;
        }
        fpr.push(fp as f64 / n_neg as f64);
        tpr.push(tp as f64 / n_pos as f64);
        thresholds.push(score);
    }

    let mut auc = 0.0;
    for k in 1..fpr.len() {
        auc += (fpr[k] - fpr[k - 1]) * 0.5 * (tpr[k] + tpr[k - 1]);
    }
    Ok(RocResult {
        auc: auc.clamp(0.0, 1.0),
        fpr,
        tpr,
        thresholds,
    })
}

/// Empirical Precision-Recall (PR) curve, Average Precision (step), and trapezoidal PR-AUC.
#[derive(Clone, Debug, PartialEq)]
pub struct PrResult {
    pub average_precision: f64,
    pub trapezoidal_auc: f64,
    pub precision: Vec<f64>,
    pub recall: Vec<f64>,
    pub thresholds: Vec<f64>,
}

/// Computes empirical Precision-Recall curve, Average Precision, and trapezoidal PR-AUC.
pub fn pr_auc(y_true: &[bool], y_score: &[f64]) -> Result<PrResult> {
    validate_finite_slice(y_score, "y_score")?;
    if y_true.len() != y_score.len() || y_true.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "pr_auc requires matched slices of length >= 2".into(),
        ));
    }
    let n_pos = y_true.iter().filter(|&&y| y).count();
    if n_pos == 0 {
        return Err(HeyHoError::InvalidFormat(
            "pr_auc requires at least one positive example".into(),
        ));
    }

    let mut order: Vec<usize> = (0..y_true.len()).collect();
    order.sort_by(|&a, &b| y_score[b].partial_cmp(&y_score[a]).unwrap_or(Ordering::Equal));

    let mut recall = vec![0.0];
    let mut precision = vec![1.0];
    let mut thresholds = vec![f64::INFINITY];
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut i = 0;
    while i < order.len() {
        let score = y_score[order[i]];
        while i < order.len() && y_score[order[i]] == score {
            if y_true[order[i]] {
                tp += 1;
            } else {
                fp += 1;
            }
            i += 1;
        }
        let rec = tp as f64 / n_pos as f64;
        let prec = tp as f64 / (tp + fp) as f64;
        recall.push(rec);
        precision.push(prec);
        thresholds.push(score);
    }

    let mut ap = 0.0;
    let mut trap = 0.0;
    for k in 1..recall.len() {
        let dr = recall[k] - recall[k - 1];
        ap += dr * precision[k];
        trap += dr * 0.5 * (precision[k] + precision[k - 1]);
    }
    Ok(PrResult {
        average_precision: ap.clamp(0.0, 1.0),
        trapezoidal_auc: trap.clamp(0.0, 1.0),
        precision,
        recall,
        thresholds,
    })
}

/// Computes the Brier score `mean((y_prob - y_true)^2)` for calibrated probabilities in `[0, 1]`.
pub fn brier_score(y_true: &[bool], y_prob: &[f64]) -> Result<f64> {
    validate_finite_slice(y_prob, "y_prob")?;
    if y_true.len() != y_prob.len() || y_true.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "brier_score requires non-empty matched slices".into(),
        ));
    }
    let mut sum_sq = 0.0;
    for (i, (&yt, &yp)) in y_true.iter().zip(y_prob.iter()).enumerate() {
        if !(0.0..=1.0).contains(&yp) {
            return Err(HeyHoError::InvalidFormat(format!(
                "brier_score y_prob[{i}] out of [0, 1]: {yp}"
            )));
        }
        let y = if yt { 1.0 } else { 0.0 };
        let d = yp - y;
        sum_sq += d * d;
    }
    Ok(sum_sq / y_true.len() as f64)
}

/// One uniform-width reliability bin for Expected Calibration Error (ECE).
#[derive(Clone, Debug, PartialEq)]
pub struct CalibrationBin {
    pub lower: f64,
    pub upper: f64,
    pub count: usize,
    pub mean_pred: f64,
    pub empirical_rate: f64,
}

/// Calibration assessment summary (ECE, MCE, Brier score, and per-bin reliability breakdown).
#[derive(Clone, Debug, PartialEq)]
pub struct CalibrationResult {
    pub ece: f64,
    pub mce: f64,
    pub brier: f64,
    pub bins: Vec<CalibrationBin>,
}

/// Computes Expected Calibration Error (ECE), Maximum Calibration Error (MCE),
/// and Brier score across `n_bins` uniform bins over `[0, 1]`.
pub fn expected_calibration_error(
    y_true: &[bool],
    y_prob: &[f64],
    n_bins: usize,
) -> Result<CalibrationResult> {
    if n_bins == 0 {
        return Err(HeyHoError::InvalidFormat(
            "expected_calibration_error requires n_bins >= 1".into(),
        ));
    }
    let brier = brier_score(y_true, y_prob)?;
    let n = y_true.len() as f64;
    let mut counts = vec![0usize; n_bins];
    let mut sum_p = vec![0.0_f64; n_bins];
    let mut sum_y = vec![0.0_f64; n_bins];

    for (&yt, &yp) in y_true.iter().zip(y_prob.iter()) {
        let mut idx = (yp * n_bins as f64).floor() as usize;
        if idx >= n_bins {
            idx = n_bins - 1;
        }
        counts[idx] += 1;
        sum_p[idx] += yp;
        if yt {
            sum_y[idx] += 1.0;
        }
    }

    let mut ece = 0.0;
    let mut mce = 0.0_f64;
    let mut bins = Vec::with_capacity(n_bins);
    for b in 0..n_bins {
        let lower = b as f64 / n_bins as f64;
        let upper = (b + 1) as f64 / n_bins as f64;
        let count = counts[b];
        let (mean_pred, empirical_rate) = if count > 0 {
            let mp = sum_p[b] / count as f64;
            let er = sum_y[b] / count as f64;
            let gap = (mp - er).abs();
            ece += (count as f64 / n) * gap;
            mce = mce.max(gap);
            (mp, er)
        } else {
            (0.0, 0.0)
        };
        bins.push(CalibrationBin {
            lower,
            upper,
            count,
            mean_pred,
            empirical_rate,
        });
    }

    Ok(CalibrationResult {
        ece,
        mce,
        brier,
        bins,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptive_stats_and_quantiles_match_known_values() {
        let data = [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0];
        let d = descriptive_stats(&data).expect("valid descriptive stats");
        assert_eq!(d.n, 8);
        assert!((d.mean - 5.0).abs() < 1e-12);
        assert!((d.median - 4.5).abs() < 1e-12);
        assert!((d.pop_std - 2.0).abs() < 1e-12);
        assert!((d.variance - 32.0 / 7.0).abs() < 1e-12);
        assert!((d.q1 - 4.0).abs() < 1e-12);
        assert!((d.q3 - 5.5).abs() < 1e-12);
        assert!((d.iqr - 1.5).abs() < 1e-12);
        assert!(d.skewness > 0.0);

        let qs = quantiles(&data, &[0.0, 0.5, 1.0]).expect("quantiles");
        assert_eq!(qs, vec![2.0, 4.5, 9.0]);
    }

    #[test]
    fn finite_input_guard_rejects_nan_and_inf_everywhere() {
        let bad_nan = [1.0, f64::NAN, 3.0];
        let bad_inf = [1.0, f64::INFINITY, 3.0];
        let ok = [1.0, 2.0, 3.0];

        assert!(descriptive_stats(&bad_nan).is_err());
        assert!(one_sample_t_test(&bad_nan, 0.0).is_err());
        assert!(welch_t_test(&bad_inf, &ok).is_err());
        assert!(student_t_test(&ok, &bad_nan).is_err());
        assert!(paired_t_test(&bad_nan, &ok).is_err());
        assert!(mann_whitney_u(&bad_nan, &ok).is_err());
        assert!(wilcoxon_signed_rank(&bad_inf, &ok).is_err());
        assert!(kruskal_wallis(&[&bad_nan[..], &ok[..]]).is_err());
        assert!(one_way_anova(&[&ok[..], &bad_inf[..]]).is_err());
        assert!(pearson_correlation(&bad_nan, &ok).is_err());
        assert!(spearman_correlation(&bad_inf, &ok).is_err());
        assert!(benjamini_hochberg(&[0.01, f64::NAN]).is_err());
        assert!(roc_auc(&[true, false, true], &bad_nan).is_err());
        assert!(brier_score(&[true, false, true], &bad_inf).is_err());
    }

    #[test]
    fn t_tests_and_distributions_match_analytical_benchmarks() {
        assert!((normal_cdf(0.0) - 0.5).abs() < 1e-13);
        assert!((normal_cdf(1.959_963_984_540_054) - 0.975).abs() < 1e-12);
        assert!((normal_quantile(0.975) - 1.959_963_984_540_054).abs() < 1e-11);
        assert!((student_t_two_tailed_p(2.262_157_162_854_099, 9.0) - 0.05).abs() < 1e-10);
        assert!((erf(1.0) - 0.842_700_792_949_715).abs() < 1e-12);

        let x = [10.0, 12.0, 14.0, 12.0];
        let r1 = one_sample_t_test(&x, 10.0).expect("one-sample");
        let expected_se = ((8.0_f64 / 3.0) / 4.0).sqrt();
        assert!((r1.t_stat - 2.0 / expected_se).abs() < 1e-12);
        assert!((r1.df - 3.0).abs() < 1e-12);
        assert!(r1.p_value > 0.05 && r1.p_value < 0.15);

        let g1 = [14.0, 15.0, 15.0, 16.0, 17.0, 18.0];
        let g2 = [10.0, 11.0, 11.0, 12.0, 13.0, 14.0];
        let w = welch_t_test(&g1, &g2).expect("welch");
        let s = student_t_test(&g1, &g2).expect("student");
        assert!((w.mean_diff - 4.0).abs() < 1e-12);
        assert!((s.df - 10.0).abs() < 1e-12);
        assert!(w.p_value < 0.002);
        assert!((w.t_stat - s.t_stat).abs() < 1e-12);

        let before = [120.0, 125.0, 130.0, 128.0, 135.0];
        let after = [115.0, 118.0, 124.0, 122.0, 129.0];
        let paired = paired_t_test(&before, &after).expect("paired");
        assert!(paired.mean_diff > 5.0);
        assert!(paired.p_value < 0.001);
    }

    #[test]
    fn nonparametric_anova_chisq_and_fisher_match_benchmarks() {
        let a = [1.0, 2.0, 2.0, 3.0, 4.0];
        let b = [5.0, 6.0, 6.0, 7.0, 8.0];
        let mw = mann_whitney_u(&a, &b).expect("mw");
        assert!((mw.u_stat - 0.0).abs() < 1e-12);
        assert!(mw.p_value < 0.02);

        let x = [10.0, 12.0, 15.0, 18.0, 20.0, 22.0, 25.0, 28.0];
        let y = [9.0, 10.5, 13.0, 15.0, 16.5, 18.0, 20.0, 22.0];
        let wx = wilcoxon_signed_rank(&x, &y).expect("wilcoxon");
        assert!(wx.exact);
        assert!((wx.w_stat - 0.0).abs() < 1e-12);
        assert!((wx.p_value - 2.0 / 256.0).abs() < 1e-12);

        let k1 = [1.0, 2.0, 3.0, 2.0];
        let k2 = [5.0, 6.0, 7.0, 6.0];
        let k3 = [10.0, 11.0, 12.0, 11.0];
        let kw = kruskal_wallis(&[&k1[..], &k2[..], &k3[..]]).expect("kw");
        assert!((kw.df - 2.0).abs() < 1e-12);
        assert!(kw.p_value < 0.01);

        let an = one_way_anova(&[&k1[..], &k2[..], &k3[..]]).expect("anova");
        assert!((an.df_between - 2.0).abs() < 1e-12);
        assert!((an.df_within - 9.0).abs() < 1e-12);
        assert!(an.f_stat > 100.0);
        assert!(an.p_value < 1e-6);

        let gof = chi_square_goodness_of_fit(
            &[16.0, 18.0, 16.0, 14.0, 12.0, 12.0],
            &[14.666_666_666_7; 6],
        )
        .expect("gof");
        assert!((gof.df - 5.0).abs() < 1e-12);
        assert!(gof.p_value > 0.5);

        let cont = chi_square_contingency(&[vec![30.0, 10.0], vec![10.0, 30.0]]).expect("cont");
        assert!((cont.chi2_stat - 20.0).abs() < 1e-12);
        assert!((cont.p_value - chi_square_sf(20.0, 1.0)).abs() < 1e-12);
        assert!((cont.cramers_v.unwrap() - 0.5).abs() < 1e-12);

        let fe = fisher_exact_2x2(3, 1, 1, 3).expect("fisher");
        assert!((fe.p_greater - 17.0 / 70.0).abs() < 1e-12);
        assert!((fe.p_two_sided - 34.0 / 70.0).abs() < 1e-12);
        assert!((fe.odds_ratio.unwrap() - 9.0).abs() < 1e-12);
    }

    #[test]
    fn correlation_ols_and_logistic_regression_converge_accurately() {
        let x = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
        let y = [3.1, 4.9, 7.2, 8.8, 11.1, 12.9];
        let pr = pearson_correlation(&x, &y).expect("pearson");
        assert!(pr.coefficient > 0.998);
        assert!(pr.p_value < 1e-5);

        let sr = spearman_correlation(&x, &y).expect("spearman");
        assert!((sr.coefficient - 1.0).abs() < 1e-12);

        let ols = ols_simple(&x, &y).expect("ols");
        assert!((ols.coefficients[0] - 1.0).abs() < 0.2);
        assert!((ols.coefficients[1] - 2.0).abs() < 0.05);
        assert!(ols.r_squared > 0.996);
        assert!(ols.p_values[1] < 1e-5);

        let xm = vec![
            vec![1.0, 0.0],
            vec![2.0, 1.0],
            vec![3.0, 0.0],
            vec![4.0, 2.0],
            vec![5.0, 1.0],
            vec![6.0, 3.0],
            vec![7.0, 2.0],
            vec![8.0, 4.0],
        ];
        let ym = vec![5.01, 6.49, 11.02, 10.98, 15.51, 15.49, 20.01, 19.99];
        let mols = ols_multiple(&xm, &ym, true).expect("multiple ols");
        assert!((mols.coefficients[0] - 2.0).abs() < 0.05);
        assert!((mols.coefficients[1] - 3.0).abs() < 0.02);
        assert!((mols.coefficients[2] + 1.5).abs() < 0.02);
        assert!(mols.adj_r_squared > 0.9999);

        let lx = vec![
            vec![-3.0],
            vec![-2.5],
            vec![-2.0],
            vec![-1.5],
            vec![-1.0],
            vec![-0.5],
            vec![-0.2],
            vec![0.2],
            vec![0.5],
            vec![1.0],
            vec![1.5],
            vec![2.0],
            vec![2.5],
            vec![3.0],
        ];
        let ly = vec![
            0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0, 1.0,
        ];
        let logi = logistic_regression_irls(&lx, &ly, true, 100, 1e-10).expect("logistic");
        assert!(logi.converged);
        assert!(logi.coefficients[1] > 1.0);
        assert!(logi.mcfadden_r2 > 0.4);
        assert!(logi.predicted_probs[0] < 0.1);
        assert!(logi.predicted_probs[13] > 0.9);
    }

    #[test]
    fn clinical_ci_bootstrap_fdr_survival_and_calibration_benchmarks() {
        let cp = clopper_pearson_ci(5, 10, 0.95).expect("cp");
        assert!((cp.lower - 0.187_086_028_447).abs() < 1e-6);
        assert!((cp.upper - 0.812_913_971_553).abs() < 1e-6);

        let cp0 = clopper_pearson_ci(0, 10, 0.95).expect("cp0");
        assert_eq!(cp0.lower, 0.0);
        assert!((cp0.upper - (1.0 - 0.025_f64.powf(0.1))).abs() < 1e-9);

        let wil = wilson_score_ci(5, 10, 0.95).expect("wilson");
        assert!(wil.lower > cp.lower && wil.upper < cp.upper);

        let c1 = [1.0, 1.2];
        let c2 = [2.0, 2.1];
        let c3 = [3.0, 3.3];
        let c4 = [4.0, 3.9];
        let clusters: Vec<&[f64]> = vec![&c1, &c2, &c3, &c4];
        let b1 = cluster_bootstrap_ci(
            &clusters,
            |xs| xs.iter().sum::<f64>() / xs.len() as f64,
            500,
            0.95,
            42,
        )
        .expect("boot1");
        let b2 = cluster_bootstrap_ci(
            &clusters,
            |xs| xs.iter().sum::<f64>() / xs.len() as f64,
            500,
            0.95,
            42,
        )
        .expect("boot2");
        assert_eq!(b1, b2);
        assert!(b1.lower < b1.estimate && b1.estimate < b1.upper);

        let pvals = [0.005, 0.011, 0.04, 0.25];
        let bh = benjamini_hochberg(&pvals).expect("bh");
        assert!((bh[0] - 0.02).abs() < 1e-12);
        assert!((bh[1] - 0.022).abs() < 1e-12);
        assert!((bh[2] - 0.053_333_333_333).abs() < 1e-9);
        assert!((bh[3] - 0.25).abs() < 1e-12);

        let holm = holm_bonferroni(&pvals).expect("holm");
        assert!((holm[0] - 0.02).abs() < 1e-12);
        assert!((holm[1] - 0.033).abs() < 1e-12);
        assert!((holm[2] - 0.08).abs() < 1e-12);
        assert!((holm[3] - 0.25).abs() < 1e-12);

        let km = kaplan_meier(&[2.0, 3.0, 5.0, 5.0, 8.0], &[true, false, true, true, true])
            .expect("km");
        assert_eq!(km.n_subjects, 5);
        assert_eq!(km.total_events, 4);
        assert!((km.steps[0].survival - 0.8).abs() < 1e-12);
        assert_eq!(km.median_survival, Some(5.0));

        let lr = log_rank_test(
            &[1.0, 2.0, 3.0, 4.0, 5.0],
            &[true, true, true, true, true],
            &[10.0, 12.0, 14.0, 16.0, 18.0],
            &[true, true, true, true, true],
        )
        .expect("logrank");
        assert!(lr.chi2_stat > 6.0);
        assert!(lr.p_value < 0.02);

        let y_true = [true, true, false, true, false, false];
        let y_prob = [0.95, 0.85, 0.60, 0.55, 0.25, 0.10];
        let roc = roc_auc(&y_true, &y_prob).expect("roc");
        assert!((roc.auc - 8.0 / 9.0).abs() < 1e-12);
        let pr = pr_auc(&y_true, &y_prob).expect("pr");
        assert!(pr.average_precision > 0.85);
        let cal = expected_calibration_error(&y_true, &y_prob, 5).expect("ece");
        assert!(cal.brier >= 0.0 && cal.brier < 0.2);
        assert!(cal.ece >= 0.0 && cal.ece <= 1.0);
    }
}
