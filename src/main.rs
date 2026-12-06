mod backup;
mod cleaner;
mod guid;
mod msi_api;
mod scanner;
mod service;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "msi-cleaner", about = "Rust port of MicrosoftProgram_Install_and_Uninstall.meta.diagcab")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List installed MSI products
    List,
    /// Detect the three root causes (read-only)
    Diagnose {
        #[arg(long)]
        product: Option<String>,
    },
    /// Force-uninstall one product (I6 flow)
    Uninstall {
        #[arg(long)]
        product: String,
        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,
        /// Proceed without restore point (I4 warning)
        #[arg(long)]
        no_restore: bool,
    },
    /// Repair dead LocalPackage (FixMSITSRS) + patch cache (FixPatchTSRS)
    RepairPatches {
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        no_restore: bool,
    },
    /// Delete msiserver\Wow64 (root cause 1)
    FixWow64 {
        #[arg(long)]
        yes: bool,
    },
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::List => {
            for p in scanner::list_products()? {
                let healthy = if p.local_package_healthy { "ok" } else { "BAD-LP" };
                println!("{}  [{healthy}]  {}", p.code, p.name);
            }
        }
        Cmd::Diagnose { product } => {
            let d = scanner::diagnose(product.as_deref())?;
            // present gates on value=="1" (TS_Wow64Detect.ps1:23); value shown raw
            println!(
                "wow64 detected={} value={:?}",
                d.wow64.present, d.wow64.value
            );
            println!("local_package issues={}", d.local_package.len());
            for i in &d.local_package {
                println!("  LP  {}  {}", i.product_or_patch, i.detail);
            }
            println!("patch_cache issues={}", d.patch_cache.len());
            for i in &d.patch_cache {
                println!("  PC  {}  {}", i.product_or_patch, i.detail);
            }
            if product.is_none() {
                println!("products={}", d.products.len());
            }
        }
        Cmd::Uninstall {
            product,
            yes,
            no_restore,
        } => {
            if !yes && !confirm(&format!("Uninstall {product}?"))? {
                anyhow::bail!("aborted");
            }
            let o = cleaner::uninstall(&product, no_restore)?;
            println!(
                "configure_ok={} rpr={} lpr={} restore_seq={:?} throttled={}",
                o.configure_ok, o.rpr_ran, o.lpr_ran, o.restore_point, o.throttled
            );
        }
        Cmd::RepairPatches { yes, no_restore } => {
            if !yes && !confirm("Repair patch cache + LocalPackage?")? {
                anyhow::bail!("aborted");
            }
            let lp = cleaner::repair_local_package("")?;
            let n = cleaner::repair_patch_cache(no_restore)?;
            println!("local_packages_rebuilt={lp} patch_actions={n}");
        }
        Cmd::FixWow64 { yes } => {
            if !yes && !confirm("Delete msiserver\\Wow64?")? {
                anyhow::bail!("aborted");
            }
            let changed = service::delete_wow64()?;
            println!("deleted={changed} clean={}", scanner::detect_wow64_flag()?.present);
        }
    }
    Ok(())
}

fn confirm(msg: &str) -> Result<bool> {
    use std::io::Write;
    print!("{msg} [y/N] ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}
