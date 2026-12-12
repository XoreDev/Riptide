//! Create (or load) the WARP account and pick a working server. No admin needed.
//! cargo run --example warp_setup -- --accept-warp-terms

fn main() -> anyhow::Result<()> {
    let agreed = std::env::args().any(|a| a == "--accept-warp-terms");
    let path = splitvpn_core::warp::account_path();
    let t = std::time::Instant::now();
    let cfg = splitvpn_core::warp::prepare(&path, agreed, &|m| println!("{m}"))?;
    println!(
        "ready in {} ms: endpoint {}, tunnel address {}, account file {}",
        t.elapsed().as_millis(),
        cfg.endpoint,
        cfg.tunnel_ipv4().unwrap(),
        path.display()
    );
    Ok(())
}
