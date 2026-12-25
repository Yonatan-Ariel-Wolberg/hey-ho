// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **GridCalc** & **TabulaPress** — Grant, Institutional TCO, Research Invoice & Sample-Cost Templates.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; zero live FX network lookups (deterministic user-supplied rates only); rejects `NaN`/`Inf` and negative costs; neutralizes spreadsheet formula injection in CSV exports via `neutralize_formula_cell`.
//! - **Key Public APIs:** `Currency`, `ExchangeRates`, `BudgetExport`, `GrantBudgetLine`, `AcademicGrantBudget`, `InstitutionalTcoComparator`, `InvoiceStatus`, `ResearchInvoice`, `ResearchInvoiceTracker`, `SampleCostLedger`
//!
//! Provides 4 verified academic financial templates with multi-currency (`USD`/`ZAR`/`EUR`/`GBP`)
//! arithmetic and synchronized CSV, Markdown, LaTeX Booktabs, JSON, and **TabulaPress** outputs.

use crate::calc_notebook::neutralize_formula_cell;
use crate::table_exporter::{
    to_csv, to_latex_booktabs, to_markdown, PublicationTable, TableEnv, TableFormatSpec,
};
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use std::collections::BTreeMap;

/// Supported ISO 4217 currencies for multi-currency academic budgeting & TCO comparisons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Currency {
    Usd,
    Zar,
    Eur,
    Gbp,
}

impl Currency {
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Usd => "USD",
            Self::Zar => "ZAR",
            Self::Eur => "EUR",
            Self::Gbp => "GBP",
        }
    }

    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Usd => "$",
            Self::Zar => "R",
            Self::Eur => "€",
            Self::Gbp => "£",
        }
    }

    /// Formats an amount with thousands separators and two decimal places.
    #[must_use]
    pub fn format_amount(self, value: f64) -> String {
        format!("{}{}", self.symbol(), format_money_plain(value))
    }
}

/// Deterministic user-supplied FX table (relative to 1 USD) — zero live internet lookups.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ExchangeRates {
    pub zar_per_usd: f64,
    pub eur_per_usd: f64,
    pub gbp_per_usd: f64,
}

impl Default for ExchangeRates {
    fn default() -> Self {
        Self {
            zar_per_usd: 18.50,
            eur_per_usd: 0.92,
            gbp_per_usd: 0.79,
        }
    }
}

impl ExchangeRates {
    /// Validates that all exchange rates are strictly positive and finite.
    pub fn validate(&self) -> Result<()> {
        for (name, rate) in [
            ("zar_per_usd", self.zar_per_usd),
            ("eur_per_usd", self.eur_per_usd),
            ("gbp_per_usd", self.gbp_per_usd),
        ] {
            if !rate.is_finite() || rate <= 0.0 {
                return Err(HeyHoError::InvalidFormat(format!(
                    "GridCalc exchange rate '{name}' must be finite and > 0, got {rate}"
                )));
            }
        }
        Ok(())
    }

    /// Converts an amount from `from` currency into `to` currency via USD pivot.
    pub fn convert(&self, amount: f64, from: Currency, to: Currency) -> Result<f64> {
        self.validate()?;
        validate_finite(amount, "amount")?;
        if from == to {
            return Ok(amount);
        }
        // Pivot all cross-currency conversions deterministically through USD using validated
        // offline FX rates so zero external network calls are ever made.
        let usd = match from {
            Currency::Usd => amount,
            Currency::Zar => amount / self.zar_per_usd,
            Currency::Eur => amount / self.eur_per_usd,
            Currency::Gbp => amount / self.gbp_per_usd,
        };
        let converted = match to {
            Currency::Usd => usd,
            Currency::Zar => usd * self.zar_per_usd,
            Currency::Eur => usd * self.eur_per_usd,
            Currency::Gbp => usd * self.gbp_per_usd,
        };
        Ok(converted)
    }
}

/// Unified financial template export payload combining structured totals, CSV,
/// Markdown, LaTeX Booktabs, and a **TabulaPress** [`PublicationTable`].
#[derive(Clone, Debug)]
pub struct BudgetExport {
    pub template_name: String,
    pub currency: Currency,
    pub table: PublicationTable,
    pub table_spec: TableFormatSpec,
    pub csv: String,
    pub markdown: String,
    pub latex: String,
    pub summary_totals: BTreeMap<String, f64>,
}

impl BudgetExport {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("engine".into(), JsonValue::String("GridCalc".into()));
        root.insert(
            "template_name".into(),
            JsonValue::String(self.template_name.clone()),
        );
        root.insert(
            "currency".into(),
            JsonValue::String(self.currency.code().into()),
        );
        let mut totals = BTreeMap::new();
        for (k, v) in &self.summary_totals {
            totals.insert(k.clone(), JsonValue::Number(round2(*v)));
        }
        root.insert("summary_totals".into(), JsonValue::Object(totals));
        root.insert(
            "headers".into(),
            JsonValue::Array(
                self.table
                    .headers
                    .iter()
                    .map(|h| JsonValue::String(h.clone()))
                    .collect(),
            ),
        );
        root.insert(
            "row_count".into(),
            JsonValue::Number(self.table.rows.len() as f64),
        );
        root.insert("csv".into(), JsonValue::String(self.csv.clone()));
        JsonValue::Object(root)
    }
}

// ---------------------------------------------------------------------------
// Template 1: AcademicGrantBudget (Direct + MTDC + Indirect / F&A Costs)
// ---------------------------------------------------------------------------

/// One direct-cost line item in an [`AcademicGrantBudget`].
#[derive(Clone, Debug, PartialEq)]
pub struct GrantBudgetLine {
    pub category: String,
    pub description: String,
    pub yearly_amounts: Vec<f64>,
    /// Whether this line is included in the Modified Total Direct Costs (MTDC) base
    /// used to compute Facilities & Administrative (indirect/overhead) costs.
    pub mtdc_eligible: bool,
}

/// Multi-year academic research grant budget calculator (direct + indirect / F&A).
#[derive(Clone, Debug, PartialEq)]
pub struct AcademicGrantBudget {
    pub project_title: String,
    pub currency: Currency,
    pub years: usize,
    pub indirect_rate_pct: f64,
    pub lines: Vec<GrantBudgetLine>,
}

impl AcademicGrantBudget {
    /// Ready-to-use academic genomics grant budget preset (3-year cohort study).
    #[must_use]
    pub fn preset_genomics_grant() -> Self {
        Self {
            project_title: "Multi-Caller Clinical Exome CNV Validation Grant".into(),
            currency: Currency::Usd,
            years: 3,
            indirect_rate_pct: 25.0,
            lines: vec![
                GrantBudgetLine {
                    category: "Personnel".into(),
                    description: "Postdoctoral Bioinformatician (1.0 FTE)".into(),
                    yearly_amounts: vec![45_000.0, 47_250.0, 49_600.0],
                    mtdc_eligible: true,
                },
                GrantBudgetLine {
                    category: "Sequencing & Assays".into(),
                    description: "Orthogonal MLPA / CMA clinical confirmation assays".into(),
                    yearly_amounts: vec![18_000.0, 22_000.0, 10_000.0],
                    mtdc_eligible: true,
                },
                GrantBudgetLine {
                    category: "Equipment".into(),
                    description: "Dedicated encrypted archival storage appliance (>5k capex)"
                        .into(),
                    yearly_amounts: vec![14_000.0, 0.0, 0.0],
                    mtdc_eligible: false,
                },
                GrantBudgetLine {
                    category: "Dissemination".into(),
                    description: "Open-access publication APCs & conference travel".into(),
                    yearly_amounts: vec![3_500.0, 4_500.0, 5_000.0],
                    mtdc_eligible: true,
                },
            ],
        }
    }

    /// Evaluates yearly and multi-year direct costs, MTDC base, indirect (F&A) overhead,
    /// and grand total, returning a **TabulaPress** [`BudgetExport`].
    pub fn build_export(&self) -> Result<BudgetExport> {
        if self.years == 0 || self.years > 10 {
            return Err(HeyHoError::InvalidFormat(format!(
                "AcademicGrantBudget years must be in 1..=10, got {}",
                self.years
            )));
        }
        validate_non_negative(self.indirect_rate_pct, "indirect_rate_pct")?;
        if self.indirect_rate_pct > 200.0 {
            return Err(HeyHoError::InvalidFormat(
                "indirect_rate_pct cannot exceed 200%".into(),
            ));
        }

        let mut yearly_direct = vec![0.0_f64; self.years];
        let mut yearly_mtdc = vec![0.0_f64; self.years];
        let mut headers = vec!["Category".to_string(), "Line Item".to_string()];
        for y in 1..=self.years {
            headers.push(format!("Year {y} ({})", self.currency.code()));
        }
        headers.push(format!("Total ({})", self.currency.code()));
        headers.push("MTDC Eligible".to_string());

        let mut rows: Vec<Vec<String>> = Vec::new();
        for line in &self.lines {
            if line.yearly_amounts.len() != self.years {
                return Err(HeyHoError::InvalidFormat(format!(
                    "grant line '{}' has {} yearly amounts, expected {}",
                    line.description,
                    line.yearly_amounts.len(),
                    self.years
                )));
            }
            let mut row = vec![line.category.clone(), line.description.clone()];
            let mut line_total = 0.0_f64;
            for (y, &amt) in line.yearly_amounts.iter().enumerate() {
                validate_non_negative(amt, "yearly_amount")?;
                yearly_direct[y] += amt;
                if line.mtdc_eligible {
                    yearly_mtdc[y] += amt;
                }
                line_total += amt;
                row.push(self.currency.format_amount(amt));
            }
            row.push(self.currency.format_amount(line_total));
            row.push(
                if line.mtdc_eligible {
                    "Yes"
                } else {
                    "No (Excluded)"
                }
                .into(),
            );
            rows.push(row);
        }

        // Separate total direct costs from Modified Total Direct Costs (MTDC) so excluded
        // capital equipment items are omitted from Facilities & Administrative (F&A) overhead.
        let direct_total: f64 = yearly_direct.iter().sum();
        let mtdc_total: f64 = yearly_mtdc.iter().sum();
        let rate = self.indirect_rate_pct / 100.0;
        let yearly_indirect: Vec<f64> = yearly_mtdc.iter().map(|m| m * rate).collect();
        let indirect_total: f64 = yearly_indirect.iter().sum();
        let yearly_grand: Vec<f64> = yearly_direct
            .iter()
            .zip(yearly_indirect.iter())
            .map(|(d, i)| d + i)
            .collect();
        let grand_total = direct_total + indirect_total;

        let midrule_before_totals = rows.len().saturating_sub(1);
        let push_summary_row = |rows: &mut Vec<Vec<String>>,
                                cat: &str,
                                desc: &str,
                                per_yr: &[f64],
                                tot: f64,
                                note: &str| {
            let mut r = vec![cat.to_string(), desc.to_string()];
            for &v in per_yr {
                r.push(self.currency.format_amount(v));
            }
            r.push(self.currency.format_amount(tot));
            r.push(note.to_string());
            rows.push(r);
        };

        push_summary_row(
            &mut rows,
            "Subtotal",
            "Total Direct Costs",
            &yearly_direct,
            direct_total,
            "—",
        );
        push_summary_row(
            &mut rows,
            "MTDC Base",
            "Modified Total Direct Costs",
            &yearly_mtdc,
            mtdc_total,
            "F&A Base",
        );
        push_summary_row(
            &mut rows,
            "Indirect (F&A)",
            &format!(
                "Facilities & Administrative ({:.1}%)",
                self.indirect_rate_pct
            ),
            &yearly_indirect,
            indirect_total,
            "Overhead",
        );
        push_summary_row(
            &mut rows,
            "Grand Total",
            "Total Requested Budget",
            &yearly_grand,
            grand_total,
            "Direct + F&A",
        );

        let mut summary_totals = BTreeMap::new();
        summary_totals.insert("direct_total".into(), direct_total);
        summary_totals.insert("mtdc_base".into(), mtdc_total);
        summary_totals.insert("indirect_fa_total".into(), indirect_total);
        summary_totals.insert("grand_total".into(), grand_total);

        let spec = TableFormatSpec {
            env: TableEnv::TabularX,
            short_caption: Some(format!("Grant Budget Summary ({})", self.currency.code())),
            caption: format!(
                "{} — Multi-year direct and indirect ({:.1}% F&A) grant budget.",
                self.project_title, self.indirect_rate_pct
            ),
            label: Some("tab:gridcalc_grant_budget".into()),
            midrules_after: vec![midrule_before_totals, rows.len().saturating_sub(2)],
            tablenotes: vec![format!(
                "Indirect F&A overhead calculated at {:.1}% of MTDC-eligible direct costs.",
                self.indirect_rate_pct
            )],
            ..TableFormatSpec::default()
        };

        finalize_budget_export(
            "AcademicGrantBudget",
            self.currency,
            PublicationTable::new(headers, rows),
            spec,
            summary_totals,
        )
    }
}

// ---------------------------------------------------------------------------
// Template 2: InstitutionalTcoComparator (Multi-Currency USD / ZAR / EUR)
// ---------------------------------------------------------------------------

/// Multi-currency On-Premise HPC vs Cloud Total Cost of Ownership comparator.
#[derive(Clone, Debug, PartialEq)]
pub struct InstitutionalTcoComparator {
    pub title: String,
    pub horizon_years: usize,
    pub base_currency: Currency,
    pub fx: ExchangeRates,
    // On-Premise components (in `base_currency`)
    pub onprem_hardware_capex: f64,
    pub onprem_storage_capex: f64,
    pub onprem_annual_power_cooling: f64,
    pub onprem_annual_maintenance: f64,
    pub onprem_annual_sysadmin: f64,
    // Cloud components (in `base_currency`)
    pub cloud_annual_compute: f64,
    pub cloud_annual_storage: f64,
    pub cloud_annual_egress: f64,
    pub cloud_annual_platform_fees: f64,
    pub cloud_annual_ops: f64,
}

impl InstitutionalTcoComparator {
    /// Realistic 5-year academic genomics HPC vs cloud TCO comparator preset.
    #[must_use]
    pub fn preset_hpc_vs_cloud() -> Self {
        Self {
            title: "5-Year Institutional Exome Analysis TCO: On-Premise HPC vs Cloud".into(),
            horizon_years: 5,
            base_currency: Currency::Usd,
            fx: ExchangeRates::default(),
            onprem_hardware_capex: 68_000.0,
            onprem_storage_capex: 24_000.0,
            onprem_annual_power_cooling: 6_500.0,
            onprem_annual_maintenance: 4_800.0,
            onprem_annual_sysadmin: 12_000.0,
            cloud_annual_compute: 34_000.0,
            cloud_annual_storage: 9_200.0,
            cloud_annual_egress: 3_600.0,
            cloud_annual_platform_fees: 8_500.0,
            cloud_annual_ops: 6_000.0,
        }
    }

    /// Computes multi-year TCO across USD, ZAR, and EUR, net savings, and break-even year.
    pub fn build_export(&self) -> Result<BudgetExport> {
        if self.horizon_years == 0 || self.horizon_years > 15 {
            return Err(HeyHoError::InvalidFormat(
                "InstitutionalTcoComparator horizon_years must be in 1..=15".into(),
            ));
        }
        self.fx.validate()?;
        for (lbl, v) in [
            ("onprem_hardware_capex", self.onprem_hardware_capex),
            ("onprem_storage_capex", self.onprem_storage_capex),
            (
                "onprem_annual_power_cooling",
                self.onprem_annual_power_cooling,
            ),
            ("onprem_annual_maintenance", self.onprem_annual_maintenance),
            ("onprem_annual_sysadmin", self.onprem_annual_sysadmin),
            ("cloud_annual_compute", self.cloud_annual_compute),
            ("cloud_annual_storage", self.cloud_annual_storage),
            ("cloud_annual_egress", self.cloud_annual_egress),
            (
                "cloud_annual_platform_fees",
                self.cloud_annual_platform_fees,
            ),
            ("cloud_annual_ops", self.cloud_annual_ops),
        ] {
            validate_non_negative(v, lbl)?;
        }

        let yrs = self.horizon_years as f64;
        let onprem_capex = self.onprem_hardware_capex + self.onprem_storage_capex;
        let onprem_annual_opex = self.onprem_annual_power_cooling
            + self.onprem_annual_maintenance
            + self.onprem_annual_sysadmin;
        let onprem_total = onprem_capex + onprem_annual_opex * yrs;

        let cloud_annual_total = self.cloud_annual_compute
            + self.cloud_annual_storage
            + self.cloud_annual_egress
            + self.cloud_annual_platform_fees
            + self.cloud_annual_ops;
        let cloud_total = cloud_annual_total * yrs;

        let net_savings_onprem = cloud_total - onprem_total;
        // CapEx payback horizon = `onprem_capex / (cloud_annual - onprem_annual_opex)`;
        // when cloud recurring OpEx is lower or equal, report `INFINITY` instead of negative years.
        let annual_opex_delta = cloud_annual_total - onprem_annual_opex;
        let breakeven_years = if annual_opex_delta > 0.0 {
            onprem_capex / annual_opex_delta
        } else {
            f64::INFINITY
        };

        let headers = vec![
            "Deployment".to_string(),
            "Cost Component".to_string(),
            format!("{} Total", Currency::Usd.code()),
            format!("{} Total", Currency::Zar.code()),
            format!("{} Total", Currency::Eur.code()),
        ];

        let mut rows = Vec::new();
        let mut push_row = |dep: &str, comp: &str, base_amt: f64| -> Result<()> {
            let usd = self
                .fx
                .convert(base_amt, self.base_currency, Currency::Usd)?;
            let zar = self
                .fx
                .convert(base_amt, self.base_currency, Currency::Zar)?;
            let eur = self
                .fx
                .convert(base_amt, self.base_currency, Currency::Eur)?;
            rows.push(vec![
                dep.to_string(),
                comp.to_string(),
                Currency::Usd.format_amount(usd),
                Currency::Zar.format_amount(zar),
                Currency::Eur.format_amount(eur),
            ]);
            Ok(())
        };

        push_row("On-Premise", "Compute & Storage CapEx", onprem_capex)?;
        push_row(
            "On-Premise",
            &format!("Power & Cooling ({} yr)", self.horizon_years),
            self.onprem_annual_power_cooling * yrs,
        )?;
        push_row(
            "On-Premise",
            &format!("Maintenance & SysAdmin ({} yr)", self.horizon_years),
            (self.onprem_annual_maintenance + self.onprem_annual_sysadmin) * yrs,
        )?;
        push_row("On-Premise Subtotal", "Total On-Premise TCO", onprem_total)?;
        push_row(
            "Cloud",
            &format!("Compute Instances ({} yr)", self.horizon_years),
            self.cloud_annual_compute * yrs,
        )?;
        push_row(
            "Cloud",
            &format!("Storage & Data Egress ({} yr)", self.horizon_years),
            (self.cloud_annual_storage + self.cloud_annual_egress) * yrs,
        )?;
        push_row(
            "Cloud",
            &format!("Platform Licensing & CloudOps ({} yr)", self.horizon_years),
            (self.cloud_annual_platform_fees + self.cloud_annual_ops) * yrs,
        )?;
        push_row("Cloud Subtotal", "Total Cloud TCO", cloud_total)?;
        push_row(
            "Comparison",
            "Net Savings (Cloud minus On-Premise)",
            net_savings_onprem,
        )?;

        let mut summary_totals = BTreeMap::new();
        summary_totals.insert(
            "onprem_total_usd".into(),
            self.fx
                .convert(onprem_total, self.base_currency, Currency::Usd)?,
        );
        summary_totals.insert(
            "onprem_total_zar".into(),
            self.fx
                .convert(onprem_total, self.base_currency, Currency::Zar)?,
        );
        summary_totals.insert(
            "onprem_total_eur".into(),
            self.fx
                .convert(onprem_total, self.base_currency, Currency::Eur)?,
        );
        summary_totals.insert(
            "cloud_total_usd".into(),
            self.fx
                .convert(cloud_total, self.base_currency, Currency::Usd)?,
        );
        summary_totals.insert(
            "cloud_total_zar".into(),
            self.fx
                .convert(cloud_total, self.base_currency, Currency::Zar)?,
        );
        summary_totals.insert(
            "cloud_total_eur".into(),
            self.fx
                .convert(cloud_total, self.base_currency, Currency::Eur)?,
        );
        summary_totals.insert(
            "net_savings_usd".into(),
            self.fx
                .convert(net_savings_onprem, self.base_currency, Currency::Usd)?,
        );
        if breakeven_years.is_finite() {
            summary_totals.insert("breakeven_years".into(), breakeven_years);
        }

        let breakeven_note = if breakeven_years.is_finite() {
            format!(
                "On-premise CapEx break-even point: {:.2} years.",
                breakeven_years
            )
        } else {
            "Cloud recurring OpEx is lower than or equal to on-premise OpEx; no CapEx break-even."
                .into()
        };

        let spec = TableFormatSpec {
            env: TableEnv::TabularX,
            short_caption: Some("Multi-Currency On-Premise vs Cloud TCO".into()),
            caption: format!(
                "{} across USD, ZAR (1 USD = {:.2} ZAR), and EUR (1 USD = {:.2} EUR).",
                self.title, self.fx.zar_per_usd, self.fx.eur_per_usd
            ),
            label: Some("tab:gridcalc_tco_comparator".into()),
            midrules_after: vec![3, 7],
            tablenotes: vec![breakeven_note],
            ..TableFormatSpec::default()
        };

        finalize_budget_export(
            "InstitutionalTcoComparator",
            self.base_currency,
            PublicationTable::new(headers, rows),
            spec,
            summary_totals,
        )
    }
}

// ---------------------------------------------------------------------------
// Template 3: ResearchInvoiceTracker
// ---------------------------------------------------------------------------

/// Payment lifecycle status of a research vendor invoice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvoiceStatus {
    Draft,
    Submitted,
    Approved,
    Paid,
    Overdue,
}

impl InvoiceStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "Draft",
            Self::Submitted => "Submitted",
            Self::Approved => "Approved",
            Self::Paid => "Paid",
            Self::Overdue => "Overdue",
        }
    }
}

/// One vendor invoice entry tracked under a grant account.
#[derive(Clone, Debug, PartialEq)]
pub struct ResearchInvoice {
    pub invoice_id: String,
    pub vendor: String,
    pub grant_code: String,
    pub category: String,
    pub issue_date: String,
    pub due_date: String,
    pub net_amount: f64,
    pub tax_rate_pct: f64,
    pub status: InvoiceStatus,
}

/// Research vendor invoice & grant burn-rate tracker.
#[derive(Clone, Debug, PartialEq)]
pub struct ResearchInvoiceTracker {
    pub title: String,
    pub currency: Currency,
    pub allocated_budget: Option<f64>,
    pub invoices: Vec<ResearchInvoice>,
}

impl ResearchInvoiceTracker {
    #[must_use]
    pub fn preset_lab_invoices() -> Self {
        Self {
            title: "Clinical Genomics Division — Research Invoice Ledger".into(),
            currency: Currency::Zar,
            allocated_budget: Some(250_000.0),
            invoices: vec![
                ResearchInvoice {
                    invoice_id: "INV-2026-001".into(),
                    vendor: "Genomic Reagents ZA".into(),
                    grant_code: "GR-HGEN-01".into(),
                    category: "Capture Kits".into(),
                    issue_date: "2026-02-01".into(),
                    due_date: "2026-03-03".into(),
                    net_amount: 85_000.0,
                    tax_rate_pct: 15.0,
                    status: InvoiceStatus::Paid,
                },
                ResearchInvoice {
                    invoice_id: "INV-2026-002".into(),
                    vendor: "Core Sequencing Facility".into(),
                    grant_code: "GR-HGEN-01".into(),
                    category: "Sequencing".into(),
                    issue_date: "2026-03-10".into(),
                    due_date: "2026-04-09".into(),
                    net_amount: 60_000.0,
                    tax_rate_pct: 15.0,
                    status: InvoiceStatus::Approved,
                },
                ResearchInvoice {
                    invoice_id: "INV-2026-003".into(),
                    vendor: "MLPA Validation Diagnostics".into(),
                    grant_code: "GR-HGEN-01".into(),
                    category: "Validation".into(),
                    issue_date: "2026-01-15".into(),
                    due_date: "2026-02-14".into(),
                    net_amount: 20_000.0,
                    tax_rate_pct: 15.0,
                    status: InvoiceStatus::Overdue,
                },
            ],
        }
    }

    /// Calculates invoice taxes, gross totals, paid/outstanding/overdue balances, and budget variance.
    pub fn build_export(&self) -> Result<BudgetExport> {
        if let Some(b) = self.allocated_budget {
            validate_non_negative(b, "allocated_budget")?;
        }
        let headers = vec![
            "Invoice ID".into(),
            "Vendor".into(),
            "Category".into(),
            "Due Date".into(),
            format!("Net ({})", self.currency.code()),
            "Tax".into(),
            format!("Gross ({})", self.currency.code()),
            "Status".into(),
        ];

        let mut rows = Vec::new();
        let mut net_total = 0.0_f64;
        let mut tax_total = 0.0_f64;
        let mut gross_total = 0.0_f64;
        let mut paid_total = 0.0_f64;
        let mut outstanding_total = 0.0_f64;
        let mut overdue_total = 0.0_f64;

        for inv in &self.invoices {
            validate_non_negative(inv.net_amount, "net_amount")?;
            validate_non_negative(inv.tax_rate_pct, "tax_rate_pct")?;
            let tax = inv.net_amount * (inv.tax_rate_pct / 100.0);
            let gross = inv.net_amount + tax;
            net_total += inv.net_amount;
            tax_total += tax;
            gross_total += gross;
            match inv.status {
                InvoiceStatus::Paid => paid_total += gross,
                InvoiceStatus::Overdue => {
                    overdue_total += gross;
                    outstanding_total += gross;
                }
                _ => outstanding_total += gross,
            }
            rows.push(vec![
                inv.invoice_id.clone(),
                inv.vendor.clone(),
                inv.category.clone(),
                inv.due_date.clone(),
                self.currency.format_amount(inv.net_amount),
                self.currency.format_amount(tax),
                self.currency.format_amount(gross),
                inv.status.as_str().to_string(),
            ]);
        }

        let mid_idx = rows.len().saturating_sub(1);
        rows.push(vec![
            "TOTAL".into(),
            format!("{} invoices", self.invoices.len()),
            "—".into(),
            "—".into(),
            self.currency.format_amount(net_total),
            self.currency.format_amount(tax_total),
            self.currency.format_amount(gross_total),
            format!("Paid: {}", self.currency.format_amount(paid_total)),
        ]);

        let mut summary_totals = BTreeMap::new();
        summary_totals.insert("net_total".into(), net_total);
        summary_totals.insert("tax_total".into(), tax_total);
        summary_totals.insert("gross_total".into(), gross_total);
        summary_totals.insert("paid_total".into(), paid_total);
        summary_totals.insert("outstanding_total".into(), outstanding_total);
        summary_totals.insert("overdue_total".into(), overdue_total);
        if let Some(budget) = self.allocated_budget {
            summary_totals.insert("allocated_budget".into(), budget);
            summary_totals.insert("remaining_budget".into(), budget - gross_total);
        }

        let spec = TableFormatSpec {
            env: TableEnv::TabularX,
            short_caption: Some("Research Invoice Tracking Ledger".into()),
            caption: format!(
                "{} — Gross invoiced {}, paid {}, outstanding {}.",
                self.title,
                self.currency.format_amount(gross_total),
                self.currency.format_amount(paid_total),
                self.currency.format_amount(outstanding_total)
            ),
            label: Some("tab:gridcalc_invoice_tracker".into()),
            midrules_after: vec![mid_idx],
            ..TableFormatSpec::default()
        };

        finalize_budget_export(
            "ResearchInvoiceTracker",
            self.currency,
            PublicationTable::new(headers, rows),
            spec,
            summary_totals,
        )
    }
}

// ---------------------------------------------------------------------------
// Template 4: SampleCostLedger (Per-Sample Cohort Unit Economics)
// ---------------------------------------------------------------------------

/// Per-sample laboratory, sequencing, compute, and orthogonal validation cost ledger.
#[derive(Clone, Debug, PartialEq)]
pub struct SampleCostLedger {
    pub cohort_name: String,
    pub currency: Currency,
    pub n_samples: usize,
    pub library_prep_per_sample: f64,
    pub exome_capture_per_sample: f64,
    pub sequencing_per_sample: f64,
    pub compute_storage_per_sample: f64,
    /// Fraction of cohort undergoing orthogonal confirmation (0.0..=1.0).
    pub orthogonal_validation_fraction: f64,
    pub orthogonal_validation_unit_cost: f64,
    /// Expected library/QC failure rate requiring re-sequencing (0.0..=50.0%).
    pub qc_resequencing_overhead_pct: f64,
}

impl SampleCostLedger {
    #[must_use]
    pub fn preset_exome_cohort() -> Self {
        Self {
            cohort_name: "Paediatric Developmental Disorder Exome Cohort".into(),
            currency: Currency::Usd,
            n_samples: 505,
            library_prep_per_sample: 42.0,
            exome_capture_per_sample: 78.0,
            sequencing_per_sample: 145.0,
            compute_storage_per_sample: 8.50,
            orthogonal_validation_fraction: 0.12,
            orthogonal_validation_unit_cost: 165.0,
            qc_resequencing_overhead_pct: 5.0,
        }
    }

    /// Computes per-sample unit costs, QC overhead, cohort grand total, and effective cost per sample.
    pub fn build_export(&self) -> Result<BudgetExport> {
        if self.n_samples == 0 {
            return Err(HeyHoError::InvalidFormat(
                "SampleCostLedger n_samples must be >= 1".into(),
            ));
        }
        for (lbl, v) in [
            ("library_prep_per_sample", self.library_prep_per_sample),
            ("exome_capture_per_sample", self.exome_capture_per_sample),
            ("sequencing_per_sample", self.sequencing_per_sample),
            (
                "compute_storage_per_sample",
                self.compute_storage_per_sample,
            ),
            (
                "orthogonal_validation_unit_cost",
                self.orthogonal_validation_unit_cost,
            ),
            (
                "qc_resequencing_overhead_pct",
                self.qc_resequencing_overhead_pct,
            ),
        ] {
            validate_non_negative(v, lbl)?;
        }
        validate_finite(
            self.orthogonal_validation_fraction,
            "orthogonal_validation_fraction",
        )?;
        if !(0.0..=1.0).contains(&self.orthogonal_validation_fraction) {
            return Err(HeyHoError::InvalidFormat(
                "orthogonal_validation_fraction must lie in [0.0, 1.0]".into(),
            ));
        }
        if self.qc_resequencing_overhead_pct > 50.0 {
            return Err(HeyHoError::InvalidFormat(
                "qc_resequencing_overhead_pct cannot exceed 50%".into(),
            ));
        }

        let n = self.n_samples as f64;
        let prep_tot = self.library_prep_per_sample * n;
        let cap_tot = self.exome_capture_per_sample * n;
        let seq_tot = self.sequencing_per_sample * n;
        let comp_tot = self.compute_storage_per_sample * n;
        let val_count = (n * self.orthogonal_validation_fraction).ceil();
        let val_tot = val_count * self.orthogonal_validation_unit_cost;
        let base_wet_dry = prep_tot + cap_tot + seq_tot + comp_tot;
        let qc_overhead =
            (prep_tot + cap_tot + seq_tot) * (self.qc_resequencing_overhead_pct / 100.0);
        let grand_total = base_wet_dry + val_tot + qc_overhead;
        let effective_per_sample = grand_total / n;

        let headers = vec![
            "Cost Component".into(),
            format!("Unit Cost ({})", self.currency.code()),
            "Quantity".into(),
            format!("Cohort Total ({})", self.currency.code()),
        ];

        let rows = vec![
            vec![
                "Library Preparation".into(),
                self.currency.format_amount(self.library_prep_per_sample),
                format!("{} samples", self.n_samples),
                self.currency.format_amount(prep_tot),
            ],
            vec![
                "Exome Target Capture".into(),
                self.currency.format_amount(self.exome_capture_per_sample),
                format!("{} samples", self.n_samples),
                self.currency.format_amount(cap_tot),
            ],
            vec![
                "Short-Read Sequencing".into(),
                self.currency.format_amount(self.sequencing_per_sample),
                format!("{} samples", self.n_samples),
                self.currency.format_amount(seq_tot),
            ],
            vec![
                "HPC Compute & Archival Storage".into(),
                self.currency.format_amount(self.compute_storage_per_sample),
                format!("{} samples", self.n_samples),
                self.currency.format_amount(comp_tot),
            ],
            vec![
                "Orthogonal Confirmation (MLPA/CMA)".into(),
                self.currency
                    .format_amount(self.orthogonal_validation_unit_cost),
                format!(
                    "{} samples ({:.1}%)",
                    val_count as usize,
                    self.orthogonal_validation_fraction * 100.0
                ),
                self.currency.format_amount(val_tot),
            ],
            vec![
                "QC Failure & Re-Sequencing Reserve".into(),
                format!("{:.1}% wet-lab", self.qc_resequencing_overhead_pct),
                "Cohort reserve".into(),
                self.currency.format_amount(qc_overhead),
            ],
            vec![
                "Total Cohort Budget".into(),
                format!(
                    "{}/sample",
                    self.currency.format_amount(effective_per_sample)
                ),
                format!("{} samples", self.n_samples),
                self.currency.format_amount(grand_total),
            ],
        ];

        let mut summary_totals = BTreeMap::new();
        summary_totals.insert("n_samples".into(), n);
        summary_totals.insert("base_wet_dry_total".into(), base_wet_dry);
        summary_totals.insert("orthogonal_validation_total".into(), val_tot);
        summary_totals.insert("qc_resequencing_overhead".into(), qc_overhead);
        summary_totals.insert("grand_total".into(), grand_total);
        summary_totals.insert("effective_cost_per_sample".into(), effective_per_sample);

        let spec = TableFormatSpec {
            env: TableEnv::TabularX,
            short_caption: Some("Per-Sample Cohort Unit Cost Ledger".into()),
            caption: format!(
                "{} (n = {}) — End-to-end sequencing, compute, validation, and QC reserve ledger.",
                self.cohort_name, self.n_samples
            ),
            label: Some("tab:gridcalc_sample_cost_ledger".into()),
            midrules_after: vec![5],
            ..TableFormatSpec::default()
        };

        finalize_budget_export(
            "SampleCostLedger",
            self.currency,
            PublicationTable::new(headers, rows),
            spec,
            summary_totals,
        )
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn finalize_budget_export(
    name: &str,
    currency: Currency,
    table: PublicationTable,
    spec: TableFormatSpec,
    summary_totals: BTreeMap<String, f64>,
) -> Result<BudgetExport> {
    // Prefix untrusted leading `=`/`+`/`-`/`@` cells in the CSV export copy via
    // `neutralize_formula_cell` to block spreadsheet DDE/formula execution on open.
    let safe_csv_table = PublicationTable {
        super_headers: table.super_headers.clone(),
        headers: table
            .headers
            .iter()
            .map(|h| neutralize_formula_cell(h))
            .collect(),
        rows: table
            .rows
            .iter()
            .map(|r| r.iter().map(|c| neutralize_formula_cell(c)).collect())
            .collect(),
    };
    let csv = to_csv(&safe_csv_table, &spec)?;
    let markdown = to_markdown(&table, &spec)?;
    let latex = to_latex_booktabs(&table, &spec)?;
    Ok(BudgetExport {
        template_name: name.to_string(),
        currency,
        table,
        table_spec: spec,
        csv,
        markdown,
        latex,
        summary_totals,
    })
}

fn validate_finite(v: f64, label: &str) -> Result<()> {
    if !v.is_finite() {
        return Err(HeyHoError::InvalidFormat(format!(
            "GridCalc '{label}' must be finite, got {v}"
        )));
    }
    Ok(())
}

fn validate_non_negative(v: f64, label: &str) -> Result<()> {
    validate_finite(v, label)?;
    if v < 0.0 {
        return Err(HeyHoError::InvalidFormat(format!(
            "GridCalc '{label}' must be non-negative, got {v}"
        )));
    }
    Ok(())
}

fn format_money_plain(value: f64) -> String {
    let neg = value < 0.0;
    let abs = value.abs();
    let fixed = format!("{abs:.2}");
    let (int_part, frac_part) = fixed.split_once('.').unwrap_or((&fixed, "00"));
    let mut with_commas = String::with_capacity(int_part.len() + int_part.len() / 3);
    for (idx, ch) in int_part.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            with_commas.push(',');
        }
        with_commas.push(ch);
    }
    let formatted_int: String = with_commas.chars().rev().collect();
    if neg {
        format!("-{formatted_int}.{frac_part}")
    } else {
        format!("{formatted_int}.{frac_part}")
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn academic_grant_budget_computes_mtdc_indirect_and_exports_tabulapress() {
        let grant = AcademicGrantBudget::preset_genomics_grant();
        let exp = grant.build_export().unwrap();

        // Direct: Personnel (141,850) + Sequencing (50,000) + Equipment (14,000) + Dissemination (13,000) = 218,850
        assert!((exp.summary_totals["direct_total"] - 218_850.0).abs() < 1e-6);
        // MTDC excludes Equipment (14,000) => 204,850
        assert!((exp.summary_totals["mtdc_base"] - 204_850.0).abs() < 1e-6);
        // Indirect 25% of 204,850 = 51,212.50
        assert!((exp.summary_totals["indirect_fa_total"] - 51_212.5).abs() < 1e-6);
        // Grand Total = 270,062.50
        assert!((exp.summary_totals["grand_total"] - 270_062.5).abs() < 1e-6);

        assert!(exp.csv.contains("Total Direct Costs"));
        assert!(exp.latex.contains("\\toprule"));
        assert!(exp.latex.contains("\\caption[Grant Budget Summary (USD)]"));
        assert!(exp.markdown.contains("Grand Total"));
        assert_eq!(exp.table.headers.len(), 7);
    }

    #[test]
    fn institutional_tco_comparator_computes_multi_currency_and_breakeven() {
        let tco = InstitutionalTcoComparator::preset_hpc_vs_cloud();
        let exp = tco.build_export().unwrap();

        // On-prem: 92,000 capex + 5 * 23,300 = 208,500 USD
        // Cloud:   5 * 61,300 = 306,500 USD
        // Savings: 98,000 USD; Break-even = 92,000 / (61,300 - 23,300) = 2.421... yrs
        assert!((exp.summary_totals["onprem_total_usd"] - 208_500.0).abs() < 1e-6);
        assert!((exp.summary_totals["cloud_total_usd"] - 306_500.0).abs() < 1e-6);
        assert!((exp.summary_totals["net_savings_usd"] - 98_000.0).abs() < 1e-6);
        assert!((exp.summary_totals["onprem_total_zar"] - 208_500.0 * 18.50).abs() < 1e-4);
        assert!((exp.summary_totals["onprem_total_eur"] - 208_500.0 * 0.92).abs() < 1e-4);
        assert!((exp.summary_totals["breakeven_years"] - (92_000.0 / 38_000.0)).abs() < 1e-6);
        assert!(exp.latex.contains("ZAR Total"));
        assert!(exp.latex.contains("EUR Total"));
    }

    #[test]
    fn invoice_tracker_and_sample_cost_ledger_compute_exact_totals_and_reject_nan() {
        let inv = ResearchInvoiceTracker::preset_lab_invoices();
        let inv_exp = inv.build_export().unwrap();
        // Net = 165,000; VAT 15% = 24,750; Gross = 189,750; Paid = 97,750; Overdue = 23,000
        assert!((inv_exp.summary_totals["net_total"] - 165_000.0).abs() < 1e-6);
        assert!((inv_exp.summary_totals["gross_total"] - 189_750.0).abs() < 1e-6);
        assert!((inv_exp.summary_totals["paid_total"] - 97_750.0).abs() < 1e-6);
        assert!((inv_exp.summary_totals["overdue_total"] - 23_000.0).abs() < 1e-6);
        assert!((inv_exp.summary_totals["remaining_budget"] - 60_250.0).abs() < 1e-6);

        let ledger = SampleCostLedger::preset_exome_cohort();
        let led_exp = ledger.build_export().unwrap();
        assert_eq!(led_exp.summary_totals["n_samples"], 505.0);
        assert!(led_exp.summary_totals["effective_cost_per_sample"] > 290.0);
        assert!(led_exp.csv.contains("Total Cohort Budget"));

        // Reject NaN/negative inputs cleanly.
        let mut bad = ledger;
        bad.sequencing_per_sample = f64::NAN;
        assert!(bad.build_export().is_err());
    }
}
