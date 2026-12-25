// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **StatLens** — Mathematical Programming, Optimization, Dense Linear Algebra, Quadrature & ODE Solvers.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; pure in-memory numerical solvers with zero I/O or subprocesses; validates finite scalars/vectors, matrix dimensions, symmetry, singularity thresholds, and bounded iteration caps.
//! - **Key Public APIs:** `LpSense`, `ConstraintSense`, `LpConstraint`, `LpProblem`, `LpStatus`, `LpSolution`, `solve_lp_simplex`, `NelderMeadConfig`, `OptimizationResult`, `nelder_mead`, `ScalarOptResult`, `golden_section_min`, `RootResult`, `newton_raphson`, `brent_root`, `DenseMatrix`, `LuDecomposition`, `EigenDecomposition`, `simpson_integrate`, `IntegrationResult`, `adaptive_simpson`, `OdeTrajectory`, `rk4_solve`
//!
//! Implements Two-Phase Simplex LP with Bland's anti-cycling rule, Nelder-Mead & golden-section
//! optimization, Newton-Raphson & Brent root-finding, partial-pivoting LU & symmetric Jacobi
//! eigendecomposition, adaptive Simpson quadrature, and classical 4th-order Runge-Kutta ODEs.

use heyho_core::error::{HeyHoError, Result};
use std::cmp::Ordering;

fn check_finite(xs: &[f64], label: &str) -> Result<()> {
    for (i, &v) in xs.iter().enumerate() {
        if !v.is_finite() {
            return Err(HeyHoError::InvalidFormat(format!(
                "{label}[{i}] is non-finite ({v})"
            )));
        }
    }
    Ok(())
}

fn check_scalar(v: f64, label: &str) -> Result<()> {
    if !v.is_finite() {
        return Err(HeyHoError::InvalidFormat(format!(
            "{label} is non-finite ({v})"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Linear Programming (Two-Phase Simplex with Bland's Rule)
// ---------------------------------------------------------------------------

/// Optimization direction for a linear program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LpSense {
    Maximize,
    Minimize,
}

/// Inequality/equality relation for an LP constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstraintSense {
    Le,
    Ge,
    Eq,
}

/// One linear constraint `sum(coeffs[j] * x[j]) <sense> rhs`.
#[derive(Clone, Debug, PartialEq)]
pub struct LpConstraint {
    pub coeffs: Vec<f64>,
    pub sense: ConstraintSense,
    pub rhs: f64,
}

/// Linear programming problem over non-negative decision variables `x >= 0`.
#[derive(Clone, Debug, PartialEq)]
pub struct LpProblem {
    pub sense: LpSense,
    pub objective: Vec<f64>,
    pub constraints: Vec<LpConstraint>,
}

/// Termination status of the Simplex solver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LpStatus {
    Optimal,
    Unbounded,
    Infeasible,
}

/// Output of [`solve_lp_simplex`].
#[derive(Clone, Debug, PartialEq)]
pub struct LpSolution {
    pub status: LpStatus,
    pub objective_value: f64,
    pub variables: Vec<f64>,
    pub iterations: usize,
}

/// Solves a linear program over `x >= 0` using Two-Phase Simplex with Bland's anti-cycling rule.
pub fn solve_lp_simplex(problem: &LpProblem) -> Result<LpSolution> {
    let n = problem.objective.len();
    let m = problem.constraints.len();
    if n == 0 {
        return Err(HeyHoError::InvalidFormat(
            "solve_lp_simplex requires at least one decision variable".into(),
        ));
    }
    check_finite(&problem.objective, "objective")?;
    for (i, c) in problem.constraints.iter().enumerate() {
        if c.coeffs.len() != n {
            return Err(HeyHoError::InvalidFormat(format!(
                "constraint {i} has {} coefficients, expected {n}",
                c.coeffs.len()
            )));
        }
        check_finite(&c.coeffs, &format!("constraint[{i}].coeffs"))?;
        check_scalar(c.rhs, &format!("constraint[{i}].rhs"))?;
    }

    // Internal maximization objective c_max.
    let sign = match problem.sense {
        LpSense::Maximize => 1.0,
        LpSense::Minimize => -1.0,
    };
    let c_max: Vec<f64> = problem.objective.iter().map(|&v| v * sign).collect();

    if m == 0 {
        if c_max.iter().any(|&v| v > 1e-12) {
            return Ok(LpSolution {
                status: LpStatus::Unbounded,
                objective_value: f64::INFINITY * sign,
                variables: vec![0.0; n],
                iterations: 0,
            });
        }
        return Ok(LpSolution {
            status: LpStatus::Optimal,
            objective_value: 0.0,
            variables: vec![0.0; n],
            iterations: 0,
        });
    }

    // Normalize all constraints so rhs >= 0.
    let mut norm_coeffs = Vec::with_capacity(m);
    let mut norm_sense = Vec::with_capacity(m);
    let mut norm_rhs = Vec::with_capacity(m);
    let mut n_slack = 0usize;
    let mut n_art = 0usize;
    for c in &problem.constraints {
        if c.rhs < 0.0 {
            norm_coeffs.push(c.coeffs.iter().map(|&v| -v).collect::<Vec<_>>());
            norm_rhs.push(-c.rhs);
            let flipped = match c.sense {
                ConstraintSense::Le => ConstraintSense::Ge,
                ConstraintSense::Ge => ConstraintSense::Le,
                ConstraintSense::Eq => ConstraintSense::Eq,
            };
            norm_sense.push(flipped);
        } else {
            norm_coeffs.push(c.coeffs.clone());
            norm_rhs.push(c.rhs);
            norm_sense.push(c.sense);
        }
        match norm_sense.last().copied().unwrap() {
            ConstraintSense::Le => n_slack += 1,
            ConstraintSense::Ge => {
                n_slack += 1;
                n_art += 1;
            }
            ConstraintSense::Eq => n_art += 1,
        }
    }

    let n_non_art = n + n_slack;
    let total_vars = n_non_art + n_art;
    let rhs_col = total_vars;

    // Tableau: m constraint rows + 1 objective row (last row).
    let mut tab = vec![vec![0.0; total_vars + 1]; m + 1];
    let mut basis = vec![0usize; m];
    let mut slack_cursor = n;
    let mut art_cursor = n_non_art;

    for i in 0..m {
        for j in 0..n {
            tab[i][j] = norm_coeffs[i][j];
        }
        tab[i][rhs_col] = norm_rhs[i];
        match norm_sense[i] {
            ConstraintSense::Le => {
                tab[i][slack_cursor] = 1.0;
                basis[i] = slack_cursor;
                slack_cursor += 1;
            }
            ConstraintSense::Ge => {
                tab[i][slack_cursor] = -1.0;
                slack_cursor += 1;
                tab[i][art_cursor] = 1.0;
                basis[i] = art_cursor;
                art_cursor += 1;
            }
            ConstraintSense::Eq => {
                tab[i][art_cursor] = 1.0;
                basis[i] = art_cursor;
                art_cursor += 1;
            }
        }
    }

    let max_iters = (m + total_vars + 10) * 50;
    let mut total_iters = 0usize;

    // Phase I (auxiliary LP): introduce artificial variables for `>=`/`=` constraints and
    // maximize `-sum(artificials)`. Optimal objective != 0 proves primal infeasibility; any
    // remaining degenerate zero-valued artificials are pivoted out before Phase II starts.
    if n_art > 0 {
        for val in &mut tab[m][n_non_art..total_vars] {
            *val = 1.0; // z + sum(a_k) = 0 -> reduced cost +1 before canonicalization
        }
        // Canonicalize: eliminate basic artificials from objective row.
        for i in 0..m {
            if basis[i] >= n_non_art {
                for j in 0..=rhs_col {
                    tab[m][j] -= tab[i][j];
                }
            }
        }
        let (status_p1, iters_p1) =
            run_simplex_pivots(&mut tab, &mut basis, total_vars, max_iters)?;
        total_iters += iters_p1;
        if status_p1 != LpStatus::Optimal || tab[m][rhs_col].abs() > 1e-7 {
            return Ok(LpSolution {
                status: LpStatus::Infeasible,
                objective_value: f64::NAN,
                variables: vec![0.0; n],
                iterations: total_iters,
            });
        }
        // Drive any zero-valued artificial variables out of the basis if possible.
        for i in 0..m {
            if basis[i] >= n_non_art {
                if let Some(enter) = (0..n_non_art).find(|&j| tab[i][j].abs() > 1e-10) {
                    pivot(&mut tab, i, enter);
                    basis[i] = enter;
                }
            }
        }
    }

    // Phase II: restore original objective over non-artificial columns.
    tab[m][..=rhs_col].fill(0.0);
    for (slot, &c_val) in tab[m].iter_mut().zip(c_max.iter()).take(n) {
        *slot = -c_val;
    }
    // Canonicalize Phase II objective row against current basis.
    for i in 0..m {
        let bcol = basis[i];
        if bcol < n_non_art {
            let coef = tab[m][bcol];
            if coef.abs() > 1e-15 {
                for j in 0..=rhs_col {
                    tab[m][j] -= coef * tab[i][j];
                }
            }
        }
    }

    let (status, iters_p2) = run_simplex_pivots(&mut tab, &mut basis, n_non_art, max_iters)?;
    total_iters += iters_p2;

    if status == LpStatus::Unbounded {
        return Ok(LpSolution {
            status: LpStatus::Unbounded,
            objective_value: f64::INFINITY * sign,
            variables: vec![0.0; n],
            iterations: total_iters,
        });
    }

    let mut vars = vec![0.0; n];
    for i in 0..m {
        if basis[i] < n {
            vars[basis[i]] = tab[i][rhs_col].max(0.0);
        }
    }
    let obj = vars
        .iter()
        .zip(problem.objective.iter())
        .map(|(&x, &c)| x * c)
        .sum();
    Ok(LpSolution {
        status: LpStatus::Optimal,
        objective_value: obj,
        variables: vars,
        iterations: total_iters,
    })
}

fn pivot(tab: &mut [Vec<f64>], piv_row: usize, piv_col: usize) {
    let ncols = tab[0].len();
    let pval = tab[piv_row][piv_col];
    for val in &mut tab[piv_row][..ncols] {
        *val /= pval;
    }
    for r in 0..tab.len() {
        if r == piv_row {
            continue;
        }
        let factor = tab[r][piv_col];
        if factor.abs() > 1e-15 {
            for j in 0..ncols {
                tab[r][j] -= factor * tab[piv_row][j];
            }
        }
    }
}

fn run_simplex_pivots(
    tab: &mut [Vec<f64>],
    basis: &mut [usize],
    active_cols: usize,
    max_iters: usize,
) -> Result<(LpStatus, usize)> {
    let m = basis.len();
    let rhs_col = tab[0].len() - 1;
    let eps = 1e-10;

    for iter in 0..max_iters {
        // Bland's anti-cycling rule: choose the smallest variable index with negative reduced
        // cost to enter, and break minimum-ratio ties by smallest leaving basis index,
        // guaranteeing finite termination on degenerate vertices. `leave == None` => unbounded.
        let enter = tab[m][..active_cols].iter().position(|&v| v < -eps);
        let Some(piv_col) = enter else {
            return Ok((LpStatus::Optimal, iter));
        };

        // Ratio test with Bland's tie-breaking on smallest basis index.
        let mut leave: Option<(usize, f64)> = None;
        for i in 0..m {
            let a_ij = tab[i][piv_col];
            if a_ij > eps {
                let ratio = tab[i][rhs_col] / a_ij;
                let better = match leave {
                    None => true,
                    Some((best_row, best_ratio)) => {
                        ratio < best_ratio - 1e-12
                            || ((ratio - best_ratio).abs() <= 1e-12 && basis[i] < basis[best_row])
                    }
                };
                if better {
                    leave = Some((i, ratio));
                }
            }
        }
        let Some((piv_row, _)) = leave else {
            return Ok((LpStatus::Unbounded, iter));
        };

        pivot(tab, piv_row, piv_col);
        basis[piv_row] = piv_col;
    }

    Err(HeyHoError::InvalidFormat(
        "Simplex iteration limit reached".into(),
    ))
}

// ---------------------------------------------------------------------------
// 2. Nelder-Mead Derivative-Free Multidimensional Minimization
// ---------------------------------------------------------------------------

/// Configuration for [`nelder_mead`].
#[derive(Clone, Debug, PartialEq)]
pub struct NelderMeadConfig {
    pub initial_step: f64,
    pub tol_f: f64,
    pub tol_x: f64,
    pub max_iter: usize,
    pub alpha: f64,
    pub gamma: f64,
    pub rho: f64,
    pub sigma: f64,
}

impl Default for NelderMeadConfig {
    fn default() -> Self {
        Self {
            initial_step: 0.5,
            tol_f: 1e-10,
            tol_x: 1e-10,
            max_iter: 2000,
            alpha: 1.0,
            gamma: 2.0,
            rho: 0.5,
            sigma: 0.5,
        }
    }
}

/// Output of a multidimensional optimization solver.
#[derive(Clone, Debug, PartialEq)]
pub struct OptimizationResult {
    pub x: Vec<f64>,
    pub f_val: f64,
    pub iterations: usize,
    pub converged: bool,
}

/// Derivative-free Nelder-Mead simplex minimization over `R^n`.
pub fn nelder_mead<F>(mut f: F, x0: &[f64], config: &NelderMeadConfig) -> Result<OptimizationResult>
where
    F: FnMut(&[f64]) -> f64,
{
    if x0.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "nelder_mead requires non-empty initial point x0".into(),
        ));
    }
    check_finite(x0, "x0")?;
    check_scalar(config.initial_step, "initial_step")?;
    check_scalar(config.tol_f, "tol_f")?;
    check_scalar(config.tol_x, "tol_x")?;
    if config.initial_step <= 0.0 || config.tol_f <= 0.0 || config.tol_x <= 0.0 {
        return Err(HeyHoError::InvalidFormat(
            "nelder_mead tolerances and initial_step must be strictly positive".into(),
        ));
    }

    let n = x0.len();
    let mut eval = |pt: &[f64]| -> Result<f64> {
        let v = f(pt);
        if !v.is_finite() {
            return Err(HeyHoError::InvalidFormat(
                "nelder_mead objective returned non-finite value".into(),
            ));
        }
        Ok(v)
    };

    let mut simplex: Vec<(Vec<f64>, f64)> = Vec::with_capacity(n + 1);
    simplex.push((x0.to_vec(), eval(x0)?));
    for i in 0..n {
        let mut v = x0.to_vec();
        let delta = if v[i].abs() > 1e-6 {
            v[i] * 0.05 * config.initial_step.signum() + config.initial_step * 0.1
        } else {
            config.initial_step
        };
        v[i] += delta;
        let fv = eval(&v)?;
        simplex.push((v, fv));
    }

    let mut converged = false;
    let mut iters = 0;

    for iter in 1..=config.max_iter {
        iters = iter;
        simplex.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(Ordering::Equal));

        let f_best = simplex[0].1;
        let f_worst = simplex[n].1;
        let max_dx = simplex[1..=n]
            .iter()
            .map(|(v, _)| {
                v.iter()
                    .zip(simplex[0].0.iter())
                    .map(|(&a, &b)| (a - b).abs())
                    .fold(0.0_f64, f64::max)
            })
            .fold(0.0_f64, f64::max);

        if (f_worst - f_best).abs() <= config.tol_f && max_dx <= config.tol_x {
            converged = true;
            break;
        }

        // Centroid of best n vertices.
        let mut centroid = vec![0.0; n];
        for (v, _) in simplex.iter().take(n) {
            for j in 0..n {
                centroid[j] += v[j];
            }
        }
        for c in &mut centroid {
            *c /= n as f64;
        }

        // Nelder-Mead simplex update: reflect worst vertex through best-`n` centroid; expand
        // if new global best, accept if better than second-worst, otherwise try outside/inside
        // contraction and finally shrink all vertices toward `simplex[0]` if contraction fails.
        let xr: Vec<f64> = (0..n)
            .map(|j| centroid[j] + config.alpha * (centroid[j] - simplex[n].0[j]))
            .collect();
        let fr = eval(&xr)?;

        if fr < simplex[0].1 {
            // Expansion.
            let xe: Vec<f64> = (0..n)
                .map(|j| centroid[j] + config.gamma * (xr[j] - centroid[j]))
                .collect();
            let fe = eval(&xe)?;
            if fe < fr {
                simplex[n] = (xe, fe);
            } else {
                simplex[n] = (xr, fr);
            }
        } else if fr < simplex[n - 1].1 {
            simplex[n] = (xr, fr);
        } else {
            // Contraction (outside or inside).
            let (xc, fc) = if fr < simplex[n].1 {
                let xc: Vec<f64> = (0..n)
                    .map(|j| centroid[j] + config.rho * (xr[j] - centroid[j]))
                    .collect();
                let fc = eval(&xc)?;
                (xc, fc)
            } else {
                let xc: Vec<f64> = (0..n)
                    .map(|j| centroid[j] + config.rho * (simplex[n].0[j] - centroid[j]))
                    .collect();
                let fc = eval(&xc)?;
                (xc, fc)
            };

            if fc < simplex[n].1.min(fr) {
                simplex[n] = (xc, fc);
            } else {
                // Shrink toward best vertex.
                let best = simplex[0].0.clone();
                for vertex in &mut simplex[1..=n] {
                    for j in 0..n {
                        vertex.0[j] = best[j] + config.sigma * (vertex.0[j] - best[j]);
                    }
                    vertex.1 = eval(&vertex.0)?;
                }
            }
        }
    }

    simplex.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(Ordering::Equal));
    Ok(OptimizationResult {
        x: simplex[0].0.clone(),
        f_val: simplex[0].1,
        iterations: iters,
        converged,
    })
}

// ---------------------------------------------------------------------------
// 3. Golden-Section 1D Minimization & Root Finding (Newton-Raphson, Brent)
// ---------------------------------------------------------------------------

/// Result of a 1D scalar minimization.
#[derive(Clone, Debug, PartialEq)]
pub struct ScalarOptResult {
    pub x: f64,
    pub f_val: f64,
    pub iterations: usize,
    pub converged: bool,
}

/// Golden-section search for a unimodal minimum on `[a, b]`.
pub fn golden_section_min<F>(
    mut f: F,
    mut a: f64,
    mut b: f64,
    tol: f64,
    max_iter: usize,
) -> Result<ScalarOptResult>
where
    F: FnMut(f64) -> f64,
{
    check_scalar(a, "a")?;
    check_scalar(b, "b")?;
    check_scalar(tol, "tol")?;
    if a >= b || tol <= 0.0 || max_iter == 0 {
        return Err(HeyHoError::InvalidFormat(
            "golden_section_min requires a < b, tol > 0, and max_iter >= 1".into(),
        ));
    }
    let inv_phi = 0.5 * (5.0_f64.sqrt() - 1.0); // 0.6180339887...
    let mut c = b - inv_phi * (b - a);
    let mut d = a + inv_phi * (b - a);
    let mut fc = f(c);
    let mut fd = f(d);
    check_scalar(fc, "f(c)")?;
    check_scalar(fd, "f(d)")?;

    let mut converged = false;
    let mut iters = 0;
    for iter in 1..=max_iter {
        iters = iter;
        if (b - a).abs() <= tol {
            converged = true;
            break;
        }
        if fc < fd {
            b = d;
            d = c;
            fd = fc;
            c = b - inv_phi * (b - a);
            fc = f(c);
            check_scalar(fc, "f(c)")?;
        } else {
            a = c;
            c = d;
            fc = fd;
            d = a + inv_phi * (b - a);
            fd = f(d);
            check_scalar(fd, "f(d)")?;
        }
    }
    let x = 0.5 * (a + b);
    let fx = f(x);
    check_scalar(fx, "f(x)")?;
    Ok(ScalarOptResult {
        x,
        f_val: fx,
        iterations: iters,
        converged,
    })
}

/// Output of a 1D root-finding algorithm.
#[derive(Clone, Debug, PartialEq)]
pub struct RootResult {
    pub root: f64,
    pub f_val: f64,
    pub iterations: usize,
    pub converged: bool,
}

/// Newton-Raphson root-finder solving `f(x) = 0` given derivative `df(x)`.
pub fn newton_raphson<F, DF>(
    mut f: F,
    mut df: DF,
    x0: f64,
    tol: f64,
    max_iter: usize,
) -> Result<RootResult>
where
    F: FnMut(f64) -> f64,
    DF: FnMut(f64) -> f64,
{
    check_scalar(x0, "x0")?;
    check_scalar(tol, "tol")?;
    if tol <= 0.0 || max_iter == 0 {
        return Err(HeyHoError::InvalidFormat(
            "newton_raphson requires tol > 0 and max_iter >= 1".into(),
        ));
    }
    let mut x = x0;
    let mut fx = f(x);
    check_scalar(fx, "f(x0)")?;
    for iter in 1..=max_iter {
        if fx.abs() <= tol {
            return Ok(RootResult {
                root: x,
                f_val: fx,
                iterations: iter - 1,
                converged: true,
            });
        }
        let dfx = df(x);
        check_scalar(dfx, "df(x)")?;
        if dfx.abs() < 1e-14 {
            return Err(HeyHoError::InvalidFormat(
                "newton_raphson encountered near-zero derivative".into(),
            ));
        }
        let next = x - fx / dfx;
        check_scalar(next, "next_x")?;
        let next_fx = f(next);
        check_scalar(next_fx, "f(next_x)")?;
        if (next - x).abs() <= tol || next_fx.abs() <= tol {
            return Ok(RootResult {
                root: next,
                f_val: next_fx,
                iterations: iter,
                converged: true,
            });
        }
        x = next;
        fx = next_fx;
    }
    Ok(RootResult {
        root: x,
        f_val: fx,
        iterations: max_iter,
        converged: false,
    })
}

/// van Wijngaarden-Dekker-Brent derivative-free root-finder on bracket `[a, b]`
/// where `f(a)` and `f(b)` have opposite signs.
pub fn brent_root<F>(
    mut f: F,
    mut a: f64,
    mut b: f64,
    tol: f64,
    max_iter: usize,
) -> Result<RootResult>
where
    F: FnMut(f64) -> f64,
{
    check_scalar(a, "a")?;
    check_scalar(b, "b")?;
    check_scalar(tol, "tol")?;
    if tol <= 0.0 || max_iter == 0 {
        return Err(HeyHoError::InvalidFormat(
            "brent_root requires tol > 0 and max_iter >= 1".into(),
        ));
    }
    let mut fa = f(a);
    let mut fb = f(b);
    check_scalar(fa, "f(a)")?;
    check_scalar(fb, "f(b)")?;
    if fa == 0.0 {
        return Ok(RootResult {
            root: a,
            f_val: 0.0,
            iterations: 0,
            converged: true,
        });
    }
    if fb == 0.0 {
        return Ok(RootResult {
            root: b,
            f_val: 0.0,
            iterations: 0,
            converged: true,
        });
    }
    if fa.signum() == fb.signum() {
        return Err(HeyHoError::InvalidFormat(
            "brent_root requires f(a) and f(b) to bracket a sign change".into(),
        ));
    }

    let mut c = b;
    let mut fc = fb;
    let mut d = b - a;
    let mut e = d;

    for iter in 1..=max_iter {
        if (fb > 0.0 && fc > 0.0) || (fb < 0.0 && fc < 0.0) {
            c = a;
            fc = fa;
            d = b - a;
            e = d;
        }
        if fc.abs() < fb.abs() {
            a = b;
            b = c;
            c = a;
            fa = fb;
            fb = fc;
            fc = fa;
        }
        let tol1 = 2.0 * f64::EPSILON * b.abs() + 0.5 * tol;
        let xm = 0.5 * (c - b);
        if xm.abs() <= tol1 || fb == 0.0 {
            return Ok(RootResult {
                root: b,
                f_val: fb,
                iterations: iter,
                converged: true,
            });
        }
        // Brent hybrid step: attempt secant (when `a == c`) or inverse quadratic interpolation
        // (`p / q`), falling back to guaranteed-progress bisection `xm` whenever the step leaves
        // the tightened bracket or shrinks slower than half the previous step `e`.
        if e.abs() >= tol1 && fa.abs() > fb.abs() {
            let s = fb / fa;
            let (p, q) = if (a - c).abs() < 1e-15 {
                (2.0 * xm * s, 1.0 - s)
            } else {
                let q1 = fa / fc;
                let r = fb / fc;
                (
                    s * (2.0 * xm * q1 * (q1 - r) - (b - a) * (r - 1.0)),
                    (q1 - 1.0) * (r - 1.0) * (s - 1.0),
                )
            };
            let (p, q) = if p > 0.0 { (p, -q) } else { (-p, q) };
            let min1 = 3.0 * xm * q - (tol1 * q).abs();
            let min2 = (e * q).abs();
            if 2.0 * p < min1.min(min2) {
                e = d;
                d = p / q;
            } else {
                d = xm;
                e = d;
            }
        } else {
            d = xm;
            e = d;
        }
        a = b;
        fa = fb;
        if d.abs() > tol1 {
            b += d;
        } else {
            b += tol1.copysign(xm);
        }
        fb = f(b);
        check_scalar(fb, "f(b)")?;
    }

    Ok(RootResult {
        root: b,
        f_val: fb,
        iterations: max_iter,
        converged: false,
    })
}

// ---------------------------------------------------------------------------
// 4. Dense Linear Algebra (LU, Solve, Inverse, Determinant, Symmetric Jacobi Eigen)
// ---------------------------------------------------------------------------

/// Row-major dense real matrix with strict dimension and finite validation.
#[derive(Clone, Debug, PartialEq)]
pub struct DenseMatrix {
    pub rows: usize,
    pub cols: usize,
    pub data: Vec<f64>,
}

/// Result of LU decomposition with partial pivoting `P * A = L * U`.
#[derive(Clone, Debug, PartialEq)]
pub struct LuDecomposition {
    pub l: DenseMatrix,
    pub u: DenseMatrix,
    pub perm: Vec<usize>,
    pub sign: f64,
}

/// Result of symmetric Jacobi eigendecomposition `A = V * diag(eigenvalues) * V^T`.
#[derive(Clone, Debug, PartialEq)]
pub struct EigenDecomposition {
    pub eigenvalues: Vec<f64>,
    pub eigenvectors: DenseMatrix,
    pub sweeps: usize,
    pub converged: bool,
}

impl DenseMatrix {
    /// Creates a dense matrix from row-major `data` of length `rows * cols`.
    pub fn new(rows: usize, cols: usize, data: Vec<f64>) -> Result<Self> {
        if rows == 0 || cols == 0 {
            return Err(HeyHoError::InvalidFormat(
                "DenseMatrix dimensions must be non-zero".into(),
            ));
        }
        let expected = rows.checked_mul(cols).ok_or_else(|| {
            HeyHoError::InvalidFormat(format!("DenseMatrix dimensions overflow: {rows} x {cols}"))
        })?;
        if data.len() != expected {
            return Err(HeyHoError::InvalidFormat(format!(
                "DenseMatrix expected {expected} elements, got {}",
                data.len()
            )));
        }
        check_finite(&data, "matrix")?;
        Ok(Self { rows, cols, data })
    }

    /// Creates a dense matrix from rows (`Vec<Vec<f64>>`).
    pub fn from_rows(rows_vec: &[Vec<f64>]) -> Result<Self> {
        if rows_vec.is_empty() || rows_vec[0].is_empty() {
            return Err(HeyHoError::InvalidFormat(
                "DenseMatrix::from_rows requires non-empty rows".into(),
            ));
        }
        let rows = rows_vec.len();
        let cols = rows_vec[0].len();
        let total = rows.checked_mul(cols).ok_or_else(|| {
            HeyHoError::InvalidFormat(format!(
                "DenseMatrix::from_rows dimensions overflow: {rows} x {cols}"
            ))
        })?;
        let mut data = Vec::with_capacity(total);
        for r in rows_vec {
            if r.len() != cols {
                return Err(HeyHoError::InvalidFormat(
                    "DenseMatrix::from_rows requires rectangular input".into(),
                ));
            }
            data.extend_from_slice(r);
        }
        Self::new(rows, cols, data)
    }

    /// Creates an `n x n` identity matrix.
    pub fn identity(n: usize) -> Result<Self> {
        if n == 0 {
            return Err(HeyHoError::InvalidFormat(
                "identity size must be >= 1".into(),
            ));
        }
        let total = n.checked_mul(n).ok_or_else(|| {
            HeyHoError::InvalidFormat(format!("DenseMatrix::identity size overflow: {n} x {n}"))
        })?;
        let mut data = vec![0.0; total];
        for i in 0..n {
            data[i * n + i] = 1.0;
        }
        Ok(Self {
            rows: n,
            cols: n,
            data,
        })
    }

    #[must_use]
    pub fn get(&self, r: usize, c: usize) -> f64 {
        self.data[r * self.cols + c]
    }

    pub fn set(&mut self, r: usize, c: usize, val: f64) {
        self.data[r * self.cols + c] = val;
    }

    /// Matrix transpose `A^T`.
    #[must_use]
    pub fn transpose(&self) -> Self {
        let mut data = vec![0.0; self.rows * self.cols];
        for r in 0..self.rows {
            for c in 0..self.cols {
                data[c * self.rows + r] = self.get(r, c);
            }
        }
        Self {
            rows: self.cols,
            cols: self.rows,
            data,
        }
    }

    /// Matrix multiplication `self * rhs`.
    pub fn matmul(&self, rhs: &Self) -> Result<Self> {
        if self.cols != rhs.rows {
            return Err(HeyHoError::InvalidFormat(format!(
                "matmul dimension mismatch: ({}x{}) * ({}x{})",
                self.rows, self.cols, rhs.rows, rhs.cols
            )));
        }
        let total = self.rows.checked_mul(rhs.cols).ok_or_else(|| {
            HeyHoError::InvalidFormat(format!(
                "matmul output dimensions overflow: {} x {}",
                self.rows, rhs.cols
            ))
        })?;
        let mut data = vec![0.0; total];
        for i in 0..self.rows {
            for k in 0..self.cols {
                let aik = self.get(i, k);
                for j in 0..rhs.cols {
                    data[i * rhs.cols + j] += aik * rhs.get(k, j);
                }
            }
        }
        Self::new(self.rows, rhs.cols, data)
    }

    /// Matrix-vector product `A * x`.
    pub fn matvec(&self, x: &[f64]) -> Result<Vec<f64>> {
        if self.cols != x.len() {
            return Err(HeyHoError::InvalidFormat(format!(
                "matvec dimension mismatch: {} cols vs {} vector len",
                self.cols,
                x.len()
            )));
        }
        check_finite(x, "x")?;
        let mut out = vec![0.0; self.rows];
        for (i, slot) in out.iter_mut().enumerate().take(self.rows) {
            let mut s = 0.0;
            for (j, &xv) in x.iter().enumerate().take(self.cols) {
                s += self.get(i, j) * xv;
            }
            *slot = s;
        }
        Ok(out)
    }

    /// Doolittle LU decomposition with partial pivoting (`P * A = L * U`).
    pub fn lu_decompose(&self) -> Result<LuDecomposition> {
        if self.rows != self.cols {
            return Err(HeyHoError::InvalidFormat(
                "lu_decompose requires a square matrix".into(),
            ));
        }
        let n = self.rows;
        let mut lu = self.clone();
        let mut perm: Vec<usize> = (0..n).collect();
        let mut sign = 1.0_f64;

        // Doolittle LU with partial pivoting: swap the largest-magnitude entry in column `k`
        // onto the diagonal to limit growth factors, flipping `sign` per swap for exact `det(A)`.
        for k in 0..n {
            let mut piv = k;
            let mut max_v = lu.get(k, k).abs();
            for i in (k + 1)..n {
                let v = lu.get(i, k).abs();
                if v > max_v {
                    max_v = v;
                    piv = i;
                }
            }
            if max_v < 1e-14 {
                return Err(HeyHoError::InvalidFormat(
                    "matrix is singular (zero pivot in LU decomposition)".into(),
                ));
            }
            if piv != k {
                perm.swap(k, piv);
                sign = -sign;
                for j in 0..n {
                    let tmp = lu.get(k, j);
                    let pv = lu.get(piv, j);
                    lu.set(k, j, pv);
                    lu.set(piv, j, tmp);
                }
            }
            let diag = lu.get(k, k);
            for i in (k + 1)..n {
                let mult = lu.get(i, k) / diag;
                lu.set(i, k, mult);
                for j in (k + 1)..n {
                    let v = lu.get(i, j) - mult * lu.get(k, j);
                    lu.set(i, j, v);
                }
            }
        }

        let mut l = DenseMatrix::identity(n)?;
        let mut u = DenseMatrix::new(n, n, vec![0.0; n * n])?;
        for i in 0..n {
            for j in 0..n {
                if i > j {
                    l.set(i, j, lu.get(i, j));
                } else {
                    u.set(i, j, lu.get(i, j));
                }
            }
        }

        Ok(LuDecomposition { l, u, perm, sign })
    }

    /// Solves the dense linear system `A * x = b` via LU decomposition with partial pivoting.
    pub fn solve(&self, b: &[f64]) -> Result<Vec<f64>> {
        if self.rows != self.cols || b.len() != self.rows {
            return Err(HeyHoError::InvalidFormat(
                "solve requires square matrix matching b.len()".into(),
            ));
        }
        check_finite(b, "b")?;
        let lu = self.lu_decompose()?;
        solve_from_lu(&lu, b)
    }

    /// Computes the exact matrix determinant via LU decomposition (`det(A) = sign * prod(diag(U))`).
    pub fn determinant(&self) -> Result<f64> {
        if self.rows != self.cols {
            return Err(HeyHoError::InvalidFormat(
                "determinant requires a square matrix".into(),
            ));
        }
        match self.lu_decompose() {
            Ok(lu) => {
                let mut prod = lu.sign;
                for i in 0..self.rows {
                    prod *= lu.u.get(i, i);
                }
                Ok(prod)
            }
            Err(_) => Ok(0.0),
        }
    }

    /// Computes the matrix inverse `A^{-1}` via LU decomposition.
    pub fn inverse(&self) -> Result<Self> {
        if self.rows != self.cols {
            return Err(HeyHoError::InvalidFormat(
                "inverse requires a square matrix".into(),
            ));
        }
        let n = self.rows;
        let lu = self.lu_decompose()?;
        let mut inv_data = vec![0.0; n * n];
        for j in 0..n {
            let mut e = vec![0.0; n];
            e[j] = 1.0;
            let col = solve_from_lu(&lu, &e)?;
            for i in 0..n {
                inv_data[i * n + j] = col[i];
            }
        }
        Self::new(n, n, inv_data)
    }

    /// Symmetric Jacobi eigendecomposition returning eigenvalues sorted descending
    /// and corresponding orthonormal eigenvectors as columns of `eigenvectors`.
    pub fn symmetric_jacobi_eigen(
        &self,
        tol: f64,
        max_sweeps: usize,
    ) -> Result<EigenDecomposition> {
        if self.rows != self.cols {
            return Err(HeyHoError::InvalidFormat(
                "symmetric_jacobi_eigen requires a square matrix".into(),
            ));
        }
        check_scalar(tol, "tol")?;
        if tol <= 0.0 || max_sweeps == 0 {
            return Err(HeyHoError::InvalidFormat(
                "symmetric_jacobi_eigen requires tol > 0 and max_sweeps >= 1".into(),
            ));
        }
        let n = self.rows;
        for i in 0..n {
            for j in (i + 1)..n {
                if (self.get(i, j) - self.get(j, i)).abs() > 1e-9 {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "matrix is not symmetric at ({i},{j}): {} vs {}",
                        self.get(i, j),
                        self.get(j, i)
                    )));
                }
            }
        }

        let mut a = self.clone();
        let mut v = DenseMatrix::identity(n)?;
        let mut converged = false;
        let mut sweeps = 0;

        for sweep in 1..=max_sweeps {
            sweeps = sweep;
            let mut max_off = 0.0_f64;
            for p in 0..n {
                for q in (p + 1)..n {
                    let apq = a.get(p, q);
                    max_off = max_off.max(apq.abs());
                    if apq.abs() <= tol {
                        continue;
                    }
                    let app = a.get(p, p);
                    let aqq = a.get(q, q);
                    // Compute the smaller root `t = sgn(tau) / (|tau| + sqrt(1 + tau^2))` of the
                    // Jacobi Givens rotation quadratic `t^2 + 2*tau*t - 1 = 0` to avoid cancellation
                    // while annihilating `a[p, q]` and orthogonally rotating `A` and eigenvectors `V`.
                    let tau = (aqq - app) / (2.0 * apq);
                    let t = if tau >= 0.0 {
                        1.0 / (tau + (1.0 + tau * tau).sqrt())
                    } else {
                        -1.0 / (-tau + (1.0 + tau * tau).sqrt())
                    };
                    let c = 1.0 / (1.0 + t * t).sqrt();
                    let s = t * c;

                    a.set(p, p, app - t * apq);
                    a.set(q, q, aqq + t * apq);
                    a.set(p, q, 0.0);
                    a.set(q, p, 0.0);

                    for r in 0..n {
                        if r != p && r != q {
                            let arp = a.get(r, p);
                            let arq = a.get(r, q);
                            let np = c * arp - s * arq;
                            let nq = s * arp + c * arq;
                            a.set(r, p, np);
                            a.set(p, r, np);
                            a.set(r, q, nq);
                            a.set(q, r, nq);
                        }
                    }
                    for r in 0..n {
                        let vrp = v.get(r, p);
                        let vrq = v.get(r, q);
                        v.set(r, p, c * vrp - s * vrq);
                        v.set(r, q, s * vrp + c * vrq);
                    }
                }
            }
            if max_off <= tol {
                converged = true;
                break;
            }
        }

        // Sort eigenvalues descending and permute eigenvector columns identically.
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&i, &j| {
            a.get(j, j)
                .partial_cmp(&a.get(i, i))
                .unwrap_or(Ordering::Equal)
        });
        let eigenvalues: Vec<f64> = order.iter().map(|&i| a.get(i, i)).collect();
        let mut sorted_v = DenseMatrix::new(n, n, vec![0.0; n * n])?;
        for (new_c, &old_c) in order.iter().enumerate() {
            for r in 0..n {
                sorted_v.set(r, new_c, v.get(r, old_c));
            }
        }

        Ok(EigenDecomposition {
            eigenvalues,
            eigenvectors: sorted_v,
            sweeps,
            converged,
        })
    }
}

fn solve_from_lu(lu: &LuDecomposition, b: &[f64]) -> Result<Vec<f64>> {
    let n = b.len();
    // Forward substitution L * y = P * b.
    let mut y = vec![0.0; n];
    for i in 0..n {
        let mut s = b[lu.perm[i]];
        for (j, &yj) in y.iter().enumerate().take(i) {
            s -= lu.l.get(i, j) * yj;
        }
        y[i] = s;
    }
    // Back substitution U * x = y.
    let mut x = vec![0.0; n];
    for i in (0..n).rev() {
        let diag = lu.u.get(i, i);
        if diag.abs() < 1e-14 {
            return Err(HeyHoError::InvalidFormat("singular U matrix".into()));
        }
        let mut s = y[i];
        for (j, &xj) in x.iter().enumerate().skip(i + 1).take(n - i - 1) {
            s -= lu.u.get(i, j) * xj;
        }
        x[i] = s / diag;
    }
    Ok(x)
}

// ---------------------------------------------------------------------------
// 5. Numerical Integration (Composite & Adaptive Simpson)
// ---------------------------------------------------------------------------

const MAX_QUADRATURE_INTERVALS: usize = 1_000_000;
const MAX_ADAPTIVE_DEPTH: usize = 20;
const MAX_ADAPTIVE_EVALS: usize = 1_000_000;
const MAX_ODE_STEPS: usize = 1_000_000;

/// Composite Simpson's 1/3 numerical quadrature over `[a, b]` with an even number of `intervals`.
pub fn simpson_integrate<F>(mut f: F, a: f64, b: f64, intervals: usize) -> Result<f64>
where
    F: FnMut(f64) -> f64,
{
    check_scalar(a, "a")?;
    check_scalar(b, "b")?;
    let span = b - a;
    check_scalar(span, "b - a")?;
    if intervals < 2 || intervals % 2 != 0 || intervals > MAX_QUADRATURE_INTERVALS {
        return Err(HeyHoError::InvalidFormat(format!(
            "simpson_integrate requires an even number of intervals in 2..={MAX_QUADRATURE_INTERVALS}, got {intervals}"
        )));
    }
    let h = span / intervals as f64;
    check_scalar(h, "h")?;
    let fa = f(a);
    let fb = f(b);
    check_scalar(fa, "f(a)")?;
    check_scalar(fb, "f(b)")?;
    let mut sum = fa + fb;
    for i in 1..intervals {
        let x = a + i as f64 * h;
        let fx = f(x);
        check_scalar(fx, "f(x)")?;
        sum += if i % 2 == 1 { 4.0 * fx } else { 2.0 * fx };
    }
    let result = sum * h / 3.0;
    check_scalar(result, "simpson_integrate result")?;
    Ok(result)
}

/// Result of adaptive Simpson quadrature.
#[derive(Clone, Debug, PartialEq)]
pub struct IntegrationResult {
    pub value: f64,
    pub error_estimate: f64,
    pub evaluations: usize,
}

/// Recursive adaptive Simpson quadrature with Richardson extrapolation.
pub fn adaptive_simpson<F>(
    mut f: F,
    a: f64,
    b: f64,
    tol: f64,
    max_depth: usize,
) -> Result<IntegrationResult>
where
    F: FnMut(f64) -> f64,
{
    check_scalar(a, "a")?;
    check_scalar(b, "b")?;
    check_scalar(tol, "tol")?;
    let span = b - a;
    check_scalar(span, "b - a")?;
    if tol <= 0.0 || max_depth == 0 || max_depth > MAX_ADAPTIVE_DEPTH {
        return Err(HeyHoError::InvalidFormat(format!(
            "adaptive_simpson requires tol > 0 and max_depth in 1..={MAX_ADAPTIVE_DEPTH}, got max_depth={max_depth}"
        )));
    }
    let m = a + 0.5 * span;
    let fa = f(a);
    let fm = f(m);
    let fb = f(b);
    check_scalar(fa, "f(a)")?;
    check_scalar(fm, "f(m)")?;
    check_scalar(fb, "f(b)")?;
    let whole = span * (fa + 4.0 * fm + fb) / 6.0;
    check_scalar(whole, "whole")?;
    let mut evals = 3usize;
    let mut err_accum = 0.0;

    let val = adaptive_simpson_rec(
        &mut f,
        a,
        b,
        fa,
        fm,
        fb,
        whole,
        tol,
        max_depth,
        &mut evals,
        &mut err_accum,
    )?;
    check_scalar(val, "adaptive_simpson value")?;
    check_scalar(err_accum, "adaptive_simpson error_estimate")?;

    Ok(IntegrationResult {
        value: val,
        error_estimate: err_accum,
        evaluations: evals,
    })
}

#[allow(clippy::too_many_arguments)]
fn adaptive_simpson_rec<F: FnMut(f64) -> f64>(
    f: &mut F,
    a: f64,
    b: f64,
    fa: f64,
    fm: f64,
    fb: f64,
    whole: f64,
    tol: f64,
    depth: usize,
    evals: &mut usize,
    err_accum: &mut f64,
) -> Result<f64> {
    if *evals + 2 > MAX_ADAPTIVE_EVALS {
        return Err(HeyHoError::InvalidFormat(format!(
            "adaptive_simpson exceeded maximum evaluation cap ({MAX_ADAPTIVE_EVALS})"
        )));
    }
    let span = b - a;
    check_scalar(span, "subinterval span")?;
    let m = a + 0.5 * span;
    let lm = a + 0.5 * (m - a);
    let rm = m + 0.5 * (b - m);
    let flm = f(lm);
    let frm = f(rm);
    *evals += 2;
    check_scalar(flm, "f(lm)")?;
    check_scalar(frm, "f(rm)")?;

    let left = (m - a) * (fa + 4.0 * flm + fm) / 6.0;
    let right = (b - m) * (fm + 4.0 * frm + fb) / 6.0;
    check_scalar(left, "left")?;
    check_scalar(right, "right")?;
    // Simpson's rule is O(h^4), so halving `h` reduces error by 2^4 = 16; thus `delta / 15`
    // estimates the remaining error and gives one order of Richardson extrapolation for free.
    let delta = left + right - whole;
    check_scalar(delta, "delta")?;
    if depth == 0 || delta.abs() <= 15.0 * tol {
        *err_accum += delta.abs() / 15.0;
        return Ok(left + right + delta / 15.0);
    }
    let l_val = adaptive_simpson_rec(
        f,
        a,
        m,
        fa,
        flm,
        fm,
        left,
        0.5 * tol,
        depth - 1,
        evals,
        err_accum,
    )?;
    let r_val = adaptive_simpson_rec(
        f,
        m,
        b,
        fm,
        frm,
        fb,
        right,
        0.5 * tol,
        depth - 1,
        evals,
        err_accum,
    )?;
    Ok(l_val + r_val)
}

// ---------------------------------------------------------------------------
// 6. 4th-Order Runge-Kutta (RK4) ODE Solver
// ---------------------------------------------------------------------------

/// Trajectory returned by [`rk4_solve`].
#[derive(Clone, Debug, PartialEq)]
pub struct OdeTrajectory {
    pub times: Vec<f64>,
    pub states: Vec<Vec<f64>>,
}

/// Classical 4th-order Runge-Kutta integrator for coupled ODE systems `dy/dt = f(t, y)`.
pub fn rk4_solve<F>(
    mut deriv: F,
    t0: f64,
    y0: &[f64],
    t_end: f64,
    steps: usize,
) -> Result<OdeTrajectory>
where
    F: FnMut(f64, &[f64]) -> Vec<f64>,
{
    check_scalar(t0, "t0")?;
    check_scalar(t_end, "t_end")?;
    let span = t_end - t0;
    check_scalar(span, "t_end - t0")?;
    check_finite(y0, "y0")?;
    if y0.is_empty() || steps == 0 || steps > MAX_ODE_STEPS {
        return Err(HeyHoError::InvalidFormat(format!(
            "rk4_solve requires non-empty initial state y0 and steps in 1..={MAX_ODE_STEPS}, got {steps}"
        )));
    }
    let dim = y0.len();
    let h = span / steps as f64;
    check_scalar(h, "h")?;

    let mut times = Vec::with_capacity(steps + 1);
    let mut states = Vec::with_capacity(steps + 1);
    let mut y = y0.to_vec();
    let mut t = t0;
    times.push(t);
    states.push(y.clone());

    let mut tmp = vec![0.0; dim];
    // Classical 4-stage RK4 step combining start (`k1`), two midpoint (`k2`, `k3`), and
    // endpoint (`k4`) derivatives with weights `(1, 2, 2, 1) / 6` for O(h^4) global accuracy.
    for step in 1..=steps {
        let k1 = deriv(t, &y);
        if k1.len() != dim {
            return Err(HeyHoError::InvalidFormat(
                "rk4_solve derivative dimension mismatch".into(),
            ));
        }
        check_finite(&k1, "k1")?;

        for j in 0..dim {
            tmp[j] = y[j] + 0.5 * h * k1[j];
        }
        let k2 = deriv(t + 0.5 * h, &tmp);
        if k2.len() != dim {
            return Err(HeyHoError::InvalidFormat(
                "rk4_solve derivative dimension mismatch".into(),
            ));
        }
        check_finite(&k2, "k2")?;

        for j in 0..dim {
            tmp[j] = y[j] + 0.5 * h * k2[j];
        }
        let k3 = deriv(t + 0.5 * h, &tmp);
        if k3.len() != dim {
            return Err(HeyHoError::InvalidFormat(
                "rk4_solve derivative dimension mismatch".into(),
            ));
        }
        check_finite(&k3, "k3")?;

        for j in 0..dim {
            tmp[j] = y[j] + h * k3[j];
        }
        let k4 = deriv(t + h, &tmp);
        if k4.len() != dim {
            return Err(HeyHoError::InvalidFormat(
                "rk4_solve derivative dimension mismatch".into(),
            ));
        }
        check_finite(&k4, "k4")?;

        for j in 0..dim {
            y[j] += (h / 6.0) * (k1[j] + 2.0 * k2[j] + 2.0 * k3[j] + k4[j]);
        }
        check_finite(&y, "state")?;
        t = t0 + step as f64 * h;
        times.push(t);
        states.push(y.clone());
    }

    Ok(OdeTrajectory { times, states })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn lp_simplex_solves_optimal_minimize_infeasible_and_unbounded() {
        // Maximize 3*x1 + 2*x2 s.t. x1 + x2 <= 4, 2*x1 + x2 <= 5, x >= 0
        // Optimum: x1 = 1, x2 = 3, obj = 9.
        let lp = LpProblem {
            sense: LpSense::Maximize,
            objective: vec![3.0, 2.0],
            constraints: vec![
                LpConstraint {
                    coeffs: vec![1.0, 1.0],
                    sense: ConstraintSense::Le,
                    rhs: 4.0,
                },
                LpConstraint {
                    coeffs: vec![2.0, 1.0],
                    sense: ConstraintSense::Le,
                    rhs: 5.0,
                },
            ],
        };
        let sol = solve_lp_simplex(&lp).expect("lp optimal");
        assert_eq!(sol.status, LpStatus::Optimal);
        assert!((sol.objective_value - 9.0).abs() < 1e-9);
        assert!((sol.variables[0] - 1.0).abs() < 1e-9);
        assert!((sol.variables[1] - 3.0).abs() < 1e-9);

        // Two-Phase Minimize with >= and = constraints:
        // Min 4*x1 + 5*x2 s.t. x1 + x2 >= 6, x1 + 2*x2 = 8, x >= 0
        // From x1 = 8 - 2*x2 -> 8 - x2 >= 6 -> x2 <= 2. Obj = 32 - 3*x2 minimized at x2=2, x1=4 -> 26.
        let lp_min = LpProblem {
            sense: LpSense::Minimize,
            objective: vec![4.0, 5.0],
            constraints: vec![
                LpConstraint {
                    coeffs: vec![1.0, 1.0],
                    sense: ConstraintSense::Ge,
                    rhs: 6.0,
                },
                LpConstraint {
                    coeffs: vec![1.0, 2.0],
                    sense: ConstraintSense::Eq,
                    rhs: 8.0,
                },
            ],
        };
        let sol_min = solve_lp_simplex(&lp_min).expect("lp minimize");
        assert_eq!(sol_min.status, LpStatus::Optimal);
        assert!((sol_min.objective_value - 26.0).abs() < 1e-9);
        assert!((sol_min.variables[0] - 4.0).abs() < 1e-9);
        assert!((sol_min.variables[1] - 2.0).abs() < 1e-9);

        // Infeasible: x1 <= 1 and x1 >= 3.
        let lp_inf = LpProblem {
            sense: LpSense::Maximize,
            objective: vec![1.0],
            constraints: vec![
                LpConstraint {
                    coeffs: vec![1.0],
                    sense: ConstraintSense::Le,
                    rhs: 1.0,
                },
                LpConstraint {
                    coeffs: vec![1.0],
                    sense: ConstraintSense::Ge,
                    rhs: 3.0,
                },
            ],
        };
        let sol_inf = solve_lp_simplex(&lp_inf).expect("lp infeasible");
        assert_eq!(sol_inf.status, LpStatus::Infeasible);

        // Unbounded: Max x1 s.t. x1 - x2 <= 1, x >= 0.
        let lp_unb = LpProblem {
            sense: LpSense::Maximize,
            objective: vec![1.0, 0.0],
            constraints: vec![LpConstraint {
                coeffs: vec![1.0, -1.0],
                sense: ConstraintSense::Le,
                rhs: 1.0,
            }],
        };
        let sol_unb = solve_lp_simplex(&lp_unb).expect("lp unbounded");
        assert_eq!(sol_unb.status, LpStatus::Unbounded);
    }

    #[test]
    fn nelder_mead_golden_section_and_root_finders_match_exact_solutions() {
        // Rosenbrock function f(x, y) = (1 - x)^2 + 100*(y - x^2)^2, min at (1, 1).
        let res = nelder_mead(
            |v| (1.0 - v[0]).powi(2) + 100.0 * (v[1] - v[0] * v[0]).powi(2),
            &[-1.2, 1.0],
            &NelderMeadConfig::default(),
        )
        .expect("nelder-mead");
        assert!(res.converged);
        assert!((res.x[0] - 1.0).abs() < 1e-5);
        assert!((res.x[1] - 1.0).abs() < 1e-5);
        assert!(res.f_val < 1e-10);

        // Golden-section min of (x - 2.5)^2 + 1 on [0, 5] (sqrt(f64::EPSILON) floor ~1.5e-8).
        let gs =
            golden_section_min(|x| (x - 2.5).powi(2) + 1.0, 0.0, 5.0, 1e-10, 200).expect("golden");
        assert!(gs.converged);
        assert!((gs.x - 2.5).abs() < 1e-7);
        assert!((gs.f_val - 1.0).abs() < 1e-12);

        // Newton-Raphson & Brent root for x^3 - 2 = 0 -> 2^(1/3).
        let target = 2.0_f64.cbrt();
        let nr =
            newton_raphson(|x| x * x * x - 2.0, |x| 3.0 * x * x, 1.5, 1e-12, 100).expect("newton");
        assert!(nr.converged);
        assert!((nr.root - target).abs() < 1e-12);

        let br = brent_root(|x| x * x * x - 2.0, 0.0, 2.0, 1e-12, 100).expect("brent");
        assert!(br.converged);
        assert!((br.root - target).abs() < 1e-12);
    }

    #[test]
    fn dense_linear_algebra_lu_solve_inverse_det_and_jacobi_eigen() {
        let a = DenseMatrix::from_rows(&[
            vec![4.0, 1.0, 2.0],
            vec![1.0, 3.0, 0.0],
            vec![2.0, 0.0, 5.0],
        ])
        .expect("matrix");
        let b = [10.0, 7.0, 17.0];
        let x = a.solve(&b).expect("solve");
        let ax = a.matvec(&x).expect("matvec");
        for i in 0..3 {
            assert!((ax[i] - b[i]).abs() < 1e-11);
        }

        // Exact determinant: 4*(15-0) - 1*(5-0) + 2*(0-6) = 60 - 5 - 12 = 43.
        let det = a.determinant().expect("det");
        assert!((det - 43.0).abs() < 1e-11);

        let inv = a.inverse().expect("inv");
        let prod = a.matmul(&inv).expect("a * inv");
        for i in 0..3 {
            for j in 0..3 {
                let expected = if i == j { 1.0 } else { 0.0 };
                assert!((prod.get(i, j) - expected).abs() < 1e-11);
            }
        }

        // Symmetric Jacobi eigen: trace = sum(lambda) = 12, det = prod(lambda) = 43, A*v = lambda*v.
        let eig = a.symmetric_jacobi_eigen(1e-12, 100).expect("eigen");
        assert!(eig.converged);
        let trace: f64 = eig.eigenvalues.iter().sum();
        let prod_ev: f64 = eig.eigenvalues.iter().product();
        assert!((trace - 12.0).abs() < 1e-10);
        assert!((prod_ev - 43.0).abs() < 1e-10);
        for k in 0..3 {
            let v: Vec<f64> = (0..3).map(|r| eig.eigenvectors.get(r, k)).collect();
            let av = a.matvec(&v).expect("Av");
            for r in 0..3 {
                assert!((av[r] - eig.eigenvalues[k] * v[r]).abs() < 1e-10);
            }
        }
    }

    #[test]
    fn quadrature_and_rk4_ode_match_closed_form_solutions() {
        // Integral of sin(x) on [0, pi] = 2.0 (n=200 => Simpson error ~6.7e-10).
        let s1 = simpson_integrate(f64::sin, 0.0, PI, 200).expect("simpson");
        assert!((s1 - 2.0).abs() < 1e-8);

        let s2 = adaptive_simpson(|x| (-x * x).exp(), 0.0, 1.0, 1e-12, 20).expect("adaptive");
        // erf(1) * sqrt(pi) / 2 ≈ 0.7468241328124271
        assert!((s2.value - 0.746_824_132_812_427_1).abs() < 1e-11);

        // Harmonic oscillator: y0' = y1, y1' = -y0 with y(0) = [1, 0] -> y(t) = [cos(t), -sin(t)].
        let traj = rk4_solve(|_t, y| vec![y[1], -y[0]], 0.0, &[1.0, 0.0], PI, 200).expect("rk4");
        let last = traj.states.last().unwrap();
        assert!((last[0] - (-1.0)).abs() < 1e-7);
        assert!(last[1].abs() < 1e-7);
    }

    #[test]
    fn rt1_dense_matrix_checked_mul_prevents_usize_overflow() {
        assert!(matches!(
            DenseMatrix::new((usize::MAX / 2) + 1, 2, vec![]),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            DenseMatrix::new(usize::MAX, usize::MAX, vec![]),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            DenseMatrix::identity(usize::MAX),
            Err(HeyHoError::InvalidFormat(_))
        ));
    }

    #[test]
    fn rt1_brent_root_sign_underflow_and_simplex_iteration_limit_handled_cleanly() {
        // Same-sign tiny values (1e-200 * 1e-200 underflows to 0.0) MUST be rejected as no sign change.
        assert!(matches!(
            brent_root(|_| 1e-200, 0.0, 1.0, 1e-12, 100),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            brent_root(|_| -1e-200, 0.0, 1.0, 1e-12, 100),
            Err(HeyHoError::InvalidFormat(_))
        ));

        // Opposite-sign tiny values still bracket cleanly and converge to the true root.
        let tiny_root = brent_root(|x| 1e-200 * (x - 0.5), 0.0, 1.0, 1e-12, 100)
            .expect("opposite-sign tiny bracket should converge");
        assert!(tiny_root.converged);
        assert!((tiny_root.root - 0.5).abs() < 1e-11);

        // Exhausting max_iters in run_simplex_pivots must return Err, never fake LpStatus::Optimal.
        let mut tab = vec![
            vec![1.0, 1.0, 1.0, 0.0, 4.0],
            vec![2.0, 1.0, 0.0, 1.0, 5.0],
            vec![-3.0, -2.0, 0.0, 0.0, 0.0],
        ];
        let mut basis = vec![2, 3];
        let lim = run_simplex_pivots(&mut tab, &mut basis, 4, 1);
        assert!(matches!(lim, Err(HeyHoError::InvalidFormat(_))));
    }

    #[test]
    fn rt2_math_prog_caps_numerical_dos_oom_and_infinite_spans() {
        // Hard step/interval/depth caps fail immediately without OOM or hang.
        assert!(matches!(
            rk4_solve(|_, y| y.to_vec(), 0.0, &[1.0], 1.0, 0),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            rk4_solve(|_, y| y.to_vec(), 0.0, &[1.0], 1.0, 1_000_001),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            rk4_solve(|_, y| y.to_vec(), 0.0, &[1.0], 1.0, usize::MAX),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            rk4_solve(|_, y| y.to_vec(), -1e308, &[1.0], 1e308, 10),
            Err(HeyHoError::InvalidFormat(_))
        ));

        assert!(matches!(
            simpson_integrate(|x| x, 0.0, 1.0, 0),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            simpson_integrate(|x| x, 0.0, 1.0, 1_000_002),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            simpson_integrate(|x| x, -1e308, 1e308, 4),
            Err(HeyHoError::InvalidFormat(_))
        ));

        assert!(matches!(
            adaptive_simpson(|x| x, 0.0, 1.0, 1e-6, 0),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            adaptive_simpson(|x| x, 0.0, 1.0, 1e-6, 21),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            adaptive_simpson(|x| x, 0.0, 1.0, 1e-6, 1000),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            adaptive_simpson(|x| x, -1e308, 1e308, 1e-6, 10),
            Err(HeyHoError::InvalidFormat(_))
        ));

        // Pathological high-frequency oscillation at max_depth=20 hits the 1_000_000 eval cap.
        let capped = adaptive_simpson(
            |x| {
                (x * 1.0e7).sin()
                    + if ((x * 1.0e6) as i64) % 2 == 0 {
                        1.0
                    } else {
                        -1.0
                    }
            },
            0.0,
            1.0,
            1e-15,
            20,
        );
        assert!(matches!(capped, Err(HeyHoError::InvalidFormat(_))));
    }
}
