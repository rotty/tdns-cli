use parcel_tasks::Parcel;

fn main() -> anyhow::Result<()> {
    let parcel = Parcel::build("tdns", env!("CARGO_PKG_VERSION"))
        .cargo_binaries(&["tdns"])
        .man_pages(&["tdns.1.md", "tdns-query.1.md", "tdns-update.1.md"])?
        .finish();
    parcel_tasks::main(parcel);
}
